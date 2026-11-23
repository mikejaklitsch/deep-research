# Consolidation plan

Goal: Deep Research is the only home for reverse-engineering tooling. Fast, accurate, modular, works on any Windows PE
(x86 and x64), one Python package `rekit`, one CLI `rk`, one MCP server. No copies or shims elsewhere: consumers are
repointed here and old files are moved into one `mktemp -d /tmp/...` folder per task.

Status: FINAL (revision 4). Revision 3 approved by the adversarial reviewer (2 rounds, 7 blockers and 6 speedups
adopted) and by the user on 2026-11-20. Revision 4 (user-approved 2026-11-20): large tasks split into pieces; the
NTW build tasks start now instead of waiting; ntw-ai-bridge work limited to its research scripts; NTW data is never
moved; the retire rule also searches ntw-train.

Progress: T0a, T1, T3, T4 done (14/14 tests). Haiku passed T3 first try in 2 min (84k tokens); the Haiku column
stands. T4 (Opus, 15 min, 124k tokens): decompiles byte-identical to the old wrappers on both targets; NTW session
6 to 7 s, EU5 session about 40 s. Found: the old wrappers' MAXMEM never applied (Ghidra 12 reads
GHIDRA_HEADLESS_MAXMEM), so old sessions ran with a 2G heap. T2 goldens partly captured (3 empty outputs at first; all 12 now have content, see tests/golden/t2/README.md).

## Rules for every task

- Scope is the task text. Anything else you notice goes in your report as one line, not into code.
- Build on the modules your task names as inputs. Never reimplement them (duplicate code is reverted).
- Edit only the files your task lists as outputs. Never edit `tests/golden/`. Do not commit; the lead reviews
  (starting with `git diff --stat tests/`) and commits per task.
- A task is done when `tests/run.py` passes when the lead runs it, not when the agent says so.
- No em dashes in docs or comments.
- Never `rm -rf` or any recursive delete, including scratch and temp directories. Move unwanted files or folders
  into a `mktemp -d /tmp/rk-retired.XXXX` folder, or use a fresh `mktemp -d` per run. Every brief repeats this rule.
- Never move, rename or delete a folder you did not create (agents share `/tmp/rk-*` names; one moved another's
  sandbox on 2026-11-20).

## Boundary

Moves here: anything that reads, scans, decompiles, annotates, emulates, hooks or judges a binary, plus the agent
waves, briefs and agent definitions for that work, plus per-binary knowledge (labels, symbols, fields, defines).

Stays in the game projects: labs, simulators, the NTW commander and hook DLL, mod code, findings notes, SUL `engine.py`
(it imports `rekit.fixedpoint` instead of carrying a copy).

Large generated data stays on the Linux disk for speed and is named in the target file: Ghidra projects (`~/ghidra_*`),
decompile output, exe copies, the Python venv (`~/.local/share/rekit/venv`). Captures move from `%TEMP%` to
`work/<target>/captures/` (gitignored, reachable from Windows Python as a `C:\` path).

ntw-ai-bridge is a live project, not only research: `dll/` (ai_bridge.dll, the in-game command channel), `lua/`,
`sim/`, `fastsim/`, `map/`, `data/` and `runs/` serve ntw-train (`/mnt/d/ntw-train`), and parts of `tools/` (for
example `fast_view.py`, `building_doors.py`, `chg*`, `cav*`) are battle and simulation tools that `sim/` and ntw-train
call. In scope there: only the reverse-engineering scripts in `tools/`, `re/*.py`, the kernel-loop scripts and the
research briefs. Never touched: `dll/`, `lua/`, `sim/`, `fastsim/`, `map/`, `data/`, `runs/`, kernel outputs.
NTW data (labels, fields, kernel status, lab notes, todo) is never moved: Deep Research reads it in place through
paths in the target file. That keeps one copy and keeps every path the bridge and ntw-train read unchanged.

## Layout (fixed by T0a)

```
rekit/            package: pe, scan, disasm, ghidra, symbols, annotate, rtti, match, nav, typed, emu/, judge/,
                  frida/, waves, fixedpoint, cli (rk), plugins/ (eu5, ntw)
targets/<name>.toml          eu5-1.4.0, eu5-1.4.6, eu5-1.4.9, ntw-1.3.0; every data path comes from here
targets/<name>/              labels.tsv, symbols.tsv, defines.json, fields/, probes/, briefs/ (NTW data is read in place, see Boundary)
ghidra_scripts/   the .java scripts
agents/, briefs/  shared agent definitions and briefs
mcp/server.py
tests/            golden/ (outputs + fixtures/ with frozen data inputs and hashes), run.py
work/             gitignored: captures, scratch
```

## Per-task cutover (replaces a big-bang cutover)

Each module task ends by repointing the consumers outside ntw-ai-bridge that it fully replaces, then moving the old
files to /tmp. Golden outputs for a script are captured (T0b) before its task starts, so retiring it loses nothing.
Consumers inside ntw-ai-bridge are repointed at the NTW cutover. `rk` is on PATH from T0a.

Retire rule (every task's acceptance): a task may retire an old file only if a search of ntw-ai-bridge AND of
`/mnt/d/ntw-train` finds no reference to it. Referenced files (for example `~/tools/ndec`, `nblocks`, `gscripts`,
`ntw-nav`, `ntw-nav-blind`, used by kfeed, scout_wave, scout_save, typed_build, retwidth, covtargets, rec_spec, the
known hook and its test) stay until the NTW cutover repoints their users. A file in doubt stays and is listed for the
user; it is never retired on a guess. Each task's acceptance runs the old-path search outside ntw-ai-bridge plus both
reference searches for anything it retires.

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
  (NTW file itself retired at the NTW cutover).

### T6b  Cross-build matcher (Opus, S to M, timeboxed to cmp145 parity). Needs T1, T2a
- `rekit/match.py`: what `cmp145.py` did (size range plus mnemonic sequence, then operands ignoring RIP, call and jump
  targets), plus string anchors.
- Acceptance: 1.4.0 scorer 0x145671100 maps to 1.4.9 0x147ec6750.

### T7  Navigator and known guard (split). Needs T4, T5a
- T7a index and lookups (Opus, M): `rekit/nav.py` with `ntw_nav` made target-generic: known, card, show with parts,
  search, unread, label, wave-known, decomp. Index from the Ghidra export (x86) or `.pdata` plus decompile call lists
  (x64). NTW data read in place via the target file. Fixes the index format the other pieces use.
- T7b graph queries (Haiku, S, after T7a): tree, callers, refs over the T7a index.
- T7c known guard (Haiku, S, after T7a): the known hook made generic; `test_ntw_known.py` ported as its judge.
- T7d EU5 lambda card (Haiku, S, after T7a): plugin view.
- Replaces: `card.py`. The `~/tools/ntw-nav` and `ntw-nav-blind` wrappers, `ntw_nav.py`, `ntw_known_hook.py` and
  `test_ntw_known.py` retire at the NTW cutover (retire rule); the ntw-nav MCP server in T14.
- Acceptance: NTW card, show, tree, known equal to golden on frozen fixtures for 5 addresses; ported known tests pass;
  EU5 card works for the scorer.

### T8a  Field and signature merge (Haiku, S). Needs T4
- `rekit/typed.py` merge parts reading NTW field data in place. Replaces (logic only; files retired at the NTW cutover):
  `fields_merge.py`, `sigs_merge.py`. Acceptance: merged TSV equal to golden on fixtures.

### T9  Emulation (split). Needs T1
- T9a (Opus, M): `rekit/emu/` with one emulator, Image and Frozen backends, x86 and x64 calls, the AVX shim. Tests
  run on saved snapshots only; nothing attaches to a running game. Acceptance: ported tests pass on frozen data; a
  pure function matches `emu.py` on 1,000 inputs.
- T9b (Opus, S, needs the user's OK and a time the game can spare): Live backend (process name from the target, a WSL
  launcher hides `cmd.exe` and `wslpath`). Acceptance: the old `win/tests/` live checks pass.
- Replaces: `emu.py`, `live_emu.py`, `win/tests/`.

### T10a  Snapshot judge, case files, fixed point (Opus, M). Needs T9
- `rekit/judge/`: case splitter (capture rows to `cases/<addr>.jsonl` and `index.json`), replay judge with plugin
  call-site adapters, one verdict format (PASS, FAIL, WEAK, missing_input). `rekit/fixedpoint.py`.
- Replaces: `replay.py`, `snap_handler.py`, `kernels/lib.py`, SUL `lambdas/lib.py` copy; repoints SUL `verify_emu.py`.
- Acceptance: 133 / 133 SUL kernels pass on the saved snapshot cases.

### T11  Frida (split). Needs T1, T6a
- T11a (Opus, M): `rekit/frida/`, one Windows-side runner (attach by target process name, optional base script, load,
  unload, handler, RPC dump, status) and a WSL control API; templates and the CModule template.
- T11b (Haiku, S): probes deduplicated by md5: active in `targets/eu5-1.4.9/probes/`, history in `probes/archive/`.
- T11c (Haiku, S, after T11a): bench tools on T1 and T6a.
- Replaces: `run_hook.py` (SUL `hook/` and snapshot), `aiprobe/run*.py`, `run_dump_on_command.py`,
  `live_disasm_run.py`, SUL `tools/frida_bench/`. Acceptance: offline attach, load, unload, stop on a test process.
  Live game only with the user's OK.

### T12  Agent waves (Haiku, S). Needs T7
- `rekit/waves.py` (agent, brief, jobs, timeout, known guard for every target, one summary), `agents/` (haiku-scout,
  haiku-translator, haiku-coder), EU5 `briefs/lambda.md`. Replaces: `wave.sh` (`scout_wave.sh` and NTW briefs move at
  the NTW cutover). Acceptance: 3-task dry wave with a stub agent; known guard blocks as before.

### T13  MCP server (Haiku, one S task per module as it lands). Needs T2a to T7
- T13.0: `mcp/server.py` skeleton (FastMCP, imports rekit in process) with the pe, disasm and ghidra tools. Then one
  small task per landed module adds its tools. Registered globally in T14; replaces the ntw-nav MCP server.
- Acceptance per task: every tool it adds is smoke-called through an MCP client.

### T14  Final config cutover (lead, S). Needs T1 to T13 (not the NTW cutover)
- `~/.claude/settings.json` hook, `~/.claude.json` MCP entries (register rekit and retire the ntw-nav MCP server and
  `~/.local/share/ntw-nav-mcp/` in the same step), `~/.claude/CLAUDE.md`, remaining memories and notes outside
  ntw-ai-bridge. Acceptance: old-path search finds only ntw-ai-bridge files (listed for the NTW cutover).

### T15  Docs (Haiku, S). With T14
- README, best-practices, workflows name `rk` commands and MCP tools; `projects/*.md` become `targets/*/README.md`;
  `tools/` snapshot moved to /tmp. Acceptance: every `rk` command in the docs parses (`--help`), and the EU5 and NTW
  smoke flows (find string, decompile, card) run.

## NTW tasks (build now; cutover later)

Building reads ntw-ai-bridge only (old scripts as reference, goldens, data in place), so these join the waves now.
- T8b typed view (split): one Haiku task per tool (`type_infer`, `type_prop`, `vtables` signatures, `fields_unknown`,
  `fields_fnwave`, `field_match`), then one Opus task for `typed_build.sh` and `typed_loop.sh`. Acceptance: typed
  rebuild matches `out_typed/` on 50 functions.
- T10b recording judge and kernel loop (split; needs T10a):
  - T10b-1 recording reader (Opus): `rec_spec`, `rec_read`. Every recording in `runs/rec` parses to the same rows.
  - T10b-2 recording replay on the T10a judge (Opus): `replay`. Same verdicts for every accepted kernel.
  - T10b-3 small tools (Haiku, one per tool): `spec_repair`, `mutate`, `seen`, `sentinel`, `retwidth`. One golden each.
  - T10b-4 kernel loop (Opus, after 1 to 3): `kloop`, `kfeed`. Kept whole: all of it reads and writes one status
    file. A dry loop over 5 kernels gives the same status rows. Labs stay as a data table.
  - T10b-5 stats and coverage (Haiku): `haiku_stats`, `cov*`. Same report.
  - Overall acceptance: verdicts for every accepted kernel in `kernels/status.tsv` unchanged.
- NTW scripts: `scout_wave.sh`, `scout_save.py`, `scout_labels.py`, `ntw_nav.py`, `ntw_known_hook.py`, NTW briefs.

NTW cutover (lead, when we choose): edits only the in-scope research files listed in Boundary.
1. Check that no ntw-ai-bridge file changed in the last hour; if one did, stop and ask.
2. Archive the whole ntw-ai-bridge tree into `work/` (gitignored) as the undo path: git cannot restore its 152
   modified and 1,037 untracked files.
3. Repoint each in-scope research file's users to `rk`, then retire the file under the retire rule (ntw-ai-bridge and
   ntw-train searches). Anything referenced from `sim/`, `fastsim/`, `dll/`, `lua/` or ntw-train stays.

## Order and waves

```
T0a -> T1 ------> T3 (Haiku calibration) -> T2a -> {T2b, T6a, T6b} -> T11
   \-> T4 (runner starts right after T0a)  -> T8a
       T9 (after T1) -> T10a
       T5a (after T3) -> T5b ; T4 + T5a -> T7 -> T12
T13 grows from T2a on.  T14, T15 last.  NTW build tasks join the waves; NTW cutover when we choose.
T0b captures goldens in the background before each wave.
```

Done (2026-11-20): every build task: T0a, T1, T2a, T2b, T3, T4, T5a, T5b (gui_name not ported: no 1.4.9 golden),
T6a, T6b, T7a-d, T8a, T8b (tools, vtables, build and loop), T9a, T10a, T10b-1..5 (kloop calls the ports in process),
T11a, T11b (copied; originals stay until the cutover), T11c (offline tools), T12, T13.0-13.3, T15 draft (docs/rk.md).
T14, T15 and the NTW cutover done (2026-11-20 evening): settings hook runs rekit.known_hook; rekit MCP registered at
user scope (ntw-nav MCP removed); docs, memories, NTW Research notes, SUL (engine.py on rekit.fixedpoint, verify_emu on
rekit.emu) repointed; bridge archived to work/ntw-cutover/ntw-ai-bridge-20261120.tar.zst, then 23 bridge pipeline
scripts, 18 scanners and the ~/tools wrappers (ntw-nav, ntw-nav-blind, ndec, ndec-typed, nblocks) became shims over
rekit; old tools retired to /tmp/rk-retired.* with a durable copy in work/ntw-cutover/retired-20261120.tar.zst.
Kept (no matching rk option yet): bridge covreport.py, type_infer.py, field_match.py, typed_build.sh, typed_loop.sh;
SUL hook/run_hook.py and the TDJ copy (test-runs cap_scores.sh uses it; rk frida not checked live); ~/tools/eu5re/win
and kernels/ (T9b live tools); gscripts/; pp-engine-research (separate repo).
Open: T9b and live Frida checks (need the user's OK and a time the game can spare).
At most 3 Opus agents at once; Haiku pieces fill the gaps.

## Who runs what

Haiku (`haiku-coder`, writes only the files its brief names): T2b, T3, T5b, T6a, T7b, T7c, T7d, T8a, T8b tools,
T10b-3, T10b-5, T11b, T11c, T12, T13 per module, T15.
Opus (`opus55`): T2a, T4, T5a, T6b, T7a, T9a, T9b, T10a, T11a, T8b scripts, T10b-1, -2, -4. Lead: T0a, T0b, T1, T14, reviews.
No Sonnet. Calibration done: Haiku passed T3 first try, so the Haiku list stands. A Haiku piece that needs heavy
rework moves to Opus.

## Consumers (found 2026-11-20)

- Per task, outside ntw-ai-bridge: `~/tools/eu5re/` (T1 to T12), `~/tools/gscripts/` and wrappers (T4, T7), SUL
  `tools/ai_build_sim/` README, report.py, verify_emu.py, lambdas/lib.py and the TDJ Merge copies (T10a, T11), SUL
  `tools/frida_bench/` (T6a, T11), `.dev-mods/references/eu5-game-systems.md`, `parallelization.md`, SUL
  `.claude/lint_manifest.json` (T11).
- T14: `~/.claude/CLAUDE.md`, `~/.claude/settings.json`, `~/.claude.json`, `~/.local/share/ntw-nav-mcp/`, memories in
  MnT-EU5, SUL, NTW Research and Napoleon-Total-War projects, NTW Research notes (`CLAUDE.md`, `README.md`,
  `simulator-stages.md`, `todo.md`).
- NTW cutover (in-scope research files only, after the retire rule): ntw-ai-bridge `tools/` (27 files), `re/briefs/` (10), `re/*.py`, `re/fields/README.md`,
  `kernels/README.md`, `fastsim/BRIEF_FIRE2.md`, `re/reach/64f790.md`.

## Out of scope

ELF, Mach-O, ARM; features beyond what the replaced scripts and pp-engine-research pieces did; labs, simulators,
the hook DLL; a GUI.
