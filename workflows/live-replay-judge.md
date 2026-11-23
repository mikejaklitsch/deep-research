# Live replay judge (EU5)

`rk emu call` (Image backend) runs pure functions only. Most engine code reads game state: pointers, heap objects, TLS. This kit runs that
code in unicorn over the memory of the running eu5.exe. It judges Python kernels that agents write from the
decompile: the real function and the kernel run on the same memory, and their results must match bit for bit.

The kit is the EU5 port of the NTW kernel loop (`rk kloop`, `re/briefs/translate.md`). NTW
replays recorded callee results. Here the callees run for real on game memory, so they need no recording.

First target: the AI converter lambdas (called at 0x147f9c801). Each lambda builds a curve (kind, p0..p4, 2^30 fixed
point) and passes it to the converter builder `FUN_141b82b60`.

## Files

rekit holds the kit (`rekit/emu/`, `rekit/judge/`, `rekit/frida/`); `targets/eu5-1.4.9.toml` names the case, kernel and
label folders. The two files with no rk command yet stay in `~/tools/eu5re/win/`.

| File | What it does |
|---|---|
| `win/live_emu.py` (no rk command yet) | `Live()` attaches to eu5.exe; `Frozen` (also `rekit.emu.Frozen`) serves the pages of a snapshot; `ctx()` gives a fresh emulator |
| `win/snap_handler.py` (no rk command yet) | Runner handler: runs the real lambda on the frozen game and saves every page it read |
| `rk -t eu5-1.4.9 judge run ADDR` | The judge (`rekit/judge/`). Runs the real lambda per case, then the kernel, and compares |
| `%TEMP%\mnt_cap\p_lsnap.js` | Snapshot capture probe (copy: `targets/eu5-1.4.9/probes/`) |
| `%TEMP%\mnt_cap\p_lcase.js` | Older live-case probe (copy: `targets/eu5-1.4.9/probes/`). Use snapshots instead |
| `%TEMP%\mnt_cap\cases\` | One case file per lambda (`<addr>.jsonl`), and `index.json` (kind and p per case) |
| `rk -t eu5-1.4.9 eu5 card ADDR` | Compact card for one lambda, about 1k tokens |
| `labels.tsv` | One line per known callee. The card shows these |
| `rekit.fixedpoint` | Fixed-point helpers from SUL `engine.py`, plus `s64`, `u64`, `cdiv`, `hi_u`, `hi_s` |
| `kernels/k_<addr>.py` | One kernel per lambda: `run(x, a)` returns p0..p4. Example: `k_148236e40.py` (6/6) |
| `briefs/lambda.md` | Translator brief: what to read, how to write the kernel, how to test, how to report |
| `agents/haiku-translator.md` | Translator agent. It may write only `kernels/k_ADDR.py` and `translate/ADDR.md` |
| `rk -t eu5-1.4.9 waves run --agent haiku-translator --brief briefs/lambda.md ADDRFILE` | Runs a wave of translators headless and in parallel; prints one summary |

## Setup

- Windows Python `C:\Python312\python.exe` (unicorn 2.1.4, capstone). From WSL: `cmd.exe /c` with `wslpath -w` paths.
- Capture needs game 1.4.9 and `rk -t eu5-1.4.9 frida run`. Replay of snapshot cases needs
  no game.
- Decompiles in `~/ghidra_proj149/tree` (`rk -t eu5-1.4.9 ghidra tree 1 1 0xADDR` for a missing one).

## live_emu.py (no rk command yet)

- `Live()` reads pages from the game on first touch (ReadProcessMemory, 64 KB chunks). `Live(require=False)` works
  with no game, for snapshot replay.
- `lv.ctx(overlays, tid, record=True)` maps page by page and keeps every page it reads in `x.record`.
- `lv.frozen(pages, base, teb)` serves only the saved pages, with the captured image base and TEB. A read outside them
  goes into `x.missing`. Pages under a stack overlay are not missing.
- `overlays = {addr: bytes}` replace memory. The judge uses this for the captured stack.
- GS = the TEB of a game thread (the main thread by default, or `tid`), so TLS reads see game values.
- `x.call(va, a1, a2, a3, a4, stack=[a5, a6])` takes a Ghidra VA or a live address (for virtual call targets).
  It returns rax (signed).
- `stop={va: cb}`: when execution reaches `va`, `cb(x)` runs and the call ends there. `peek=True`: record and go on.
- Unicorn 2.1 has no AVX. `call()` catches INSN_INVALID, emulates 128 and 256-bit `vmov*` and `vzeroupper`, then
  resumes. Other AVX instructions still fail, and the error names the RIP.
- Reads for kernels: `x.q`, `x.d`, `x.w` (signed), `x.b` (0..255), `x.g(va)` (live address of a global), `x.alloc(n)`.

## Capture (snapshot cases)

`p_lsnap.js` keeps 6 cases per lambda and freezes the worker thread at capture time:

1. onEnter at 0x147f9c7f0 (before the lambda call) sends `{freeze: row}`: the lambda address, rcx, rbp, r12, r14,
   rsp, the thread id and the whole stack from rsp to the stack top. Then the thread waits on `recv('go' + tid)`.
2. The runner calls `snap_handler.handle(row)` (no rk command yet). It runs the real lambda with `record=True` and adds the pages, the
   image base and the TEB to the row. Then the runner posts `go<tid>` and the thread goes on.
3. onEnter at 0x147f9c834 (after the call) sends `{check: {seq, kind, p}}`: the curve the game built. The runner
   completes the row with it.

Load it with the handler form of the runner `load` command (`Handle.load(js, out, handler=...)`, `frida-hooks.md`):
`p_lsnap.js`, `lsnap.jsonl`, `~/tools/eu5re/win/snap_handler.py` (the handler has no rk command yet).
Then `rk -t eu5-1.4.9 judge split [--cases CASES] lsnap.jsonl` writes `cases/<addr>.jsonl` and `cases/index.json` for
`rk eu5 card`.

Live cases (`p_lcase.js`) keep only the stack and read the rest from the game at replay. They need the game paused
during the replay, inside the same game day as the capture. State drift makes them unreliable (see Findings).

## Judge

```
rk -t eu5-1.4.9 judge run --json k_ADDR.json ADDR      # cases and kernels from the target file, or --cases, --kernels
rk -t eu5-1.4.9 judge run --all                        # every case file in one run
```

- The judge reads snapshot rows (`pages`, `base`, `teb`) or live rows. `--truth-only` (old `win/replay.py` only) checks the
  emulator against the capture before any kernel work.
- Truth: the real lambda runs with the captured registers and stack. A peek stop at `FUN_141b82b60` reads the CURVE
  (r8): kind and p0..p4. Then `k_<addr>.py run(x, a)` runs on a fresh emulator with the same memory.
- The kernel must return the p values that the kind uses (`USED` in `rekit/judge/eu5.py`). Unused values are ignored.
- Output: `ADDR PASS n/n kind K capture_match m/n`, or `FAIL` with up to 3 fails (`want`, `got`) in the JSON.
- `missing_input`: the kernel read a page that the real code never read. The offset or base is wrong.
- `WEAK constant p[i]` after PASS: that p had one value in every case. The cases cannot prove the branch that sets it.
- `capture_match` compares the converter built in the emulator with the captured one. It is a setup check only.

### Perturbed cases for WEAK verdicts

A WEAK pass proves little: a kernel that hard-codes the constant slot passes too. Re-judge with varied inputs:

```
rk -t eu5-1.4.9 judge run --all --perturb 20 --json perturb.json
148210eb0 WEAK -> PASS near 102/102 all 126/126 distinct 1 -> 38 varied near 96 extreme 24 of 120
```

- Each saved case gets N copies with one to three scalar inputs the real run read (game memory, defines) rewritten,
  and N "page" copies with one to three other qwords on the pages it read moved in the NEAR band (the real output
  stays put; a kernel reading a field the code does not fails). Values the run dereferences are pointers and are
  never varied. The real lambda and the kernel both run on the varied pages; copies the real run cannot finish are
  dropped and counted by reason.
- `FAIL` means a NEAR copy (values in the saved range) failed: the formula is wrong. `FAIL_RANGE` means only EXTREME
  copies (huge magnitudes, I64 limits) failed: a saturation or overflow branch is missing. Game values in 1e5 fixed
  point rarely get there, so fix FAIL first.
- `CONST`: the real code gave one output on every saved and varied case (enough read copies) and the kernel matches.
  The function ignores every value the perturbation reaches; that is not a proof it is constant (callee results and
  untaken branches stay untested), so check its literals against the code.
- A kernel that stays WEAK has slots that were the same in every real run: literals of the function (kind 2 p1 = 1.0)
  or values the perturbation does not reach. Those slots need a capture aimed at them. A kernel
  with one saved case stays WEAK too: N copies of one case are under the thin-evidence floor (30 judged, 25%).
- A kernel without saved cases (registry lambdas no capture hit) cannot be perturbed: judge it with `rk judge fn` and
  a declared case layout (tests/golden/judge_fn/k_14820ea20.py).

## Translation loop

1. `rk -t eu5-1.4.9 eu5 card ADDR`: kind, case p values, labelled callees, and the decompile with locals dropped and fixed-point
   magic constants named. A NOTE says that Ghidra splits stack arrays (`alStack_170[3]` is `lStack_158`).
2. The translator follows `briefs/lambda.md`. It calls callees with `x.call` and does not read their decompiles.
   It translates every branch, and never drops one as dead.
3. `rk -t eu5-1.4.9 waves run --agent haiku-translator --brief briefs/lambda.md --pass-dir translate ADDRFILE` in a
   background Bash call (one notification per wave). `--pass-dir` skips addresses whose `translate/ADDR.md` says PASS.
   `--timeout` sets the time per task (default 900 s), `--jobs` the parallel tasks (default 8).
4. The lead reads the FAIL and WEAK reports, adds labels for callees that come up often, and runs the next wave.

A PASS is the judge's result, not the agent's claim. For another call site, write a probe that freezes the thread
and sends the registers and the whole stack at the call, then change `Args` and the stop address in `rekit/judge/eu5.py`.

## Findings (1.4.9, 2026-11-20)

- Snapshot cases: 648 cases, 119 of 119 lambdas reproduce the game's built curve bit for bit. Median 9 pages per case,
  about 180 KB per case.
- Live cases (before snapshots): 114 of 122 lambdas matched. The other 8 differed only through state that changed
  between capture and pause (same day). A month tick between capture and replay dropped the match rate sharply.
- Drift can make a wrong kernel pass. A haiku kernel passed 6/6 on live cases with a wrong p3: drift had made p3 = 0
  in every case. The snapshot judge rejected it at 1/6.
- The TLS thread choice did not change any result.
- The lambdas read an evaluation context on the frames of the worker's callers. The probe must copy the whole worker
  stack (rsp to stack top, about 77 KB per case). The current frame only is not enough.
- The capture probe reads the builder's output. The judge reads the builder's input. Do not mix the two.

## Results and lessons (2026-11-20, EU5 1.4.9 building utility)

- 121 converter lambdas and 12 valuation weight / inherent virtual calls: 133 / 133 kernels pass the snapshot judge.
  Kernels live in SUL `tools/ai_build_sim/lambdas/`.
- Wave 1 (67 lambdas, old cards): 63 pass. The 4 misses were element-scaled pointer math, a Ghidra address used
  without `x.g()`, an eager global read, and a dropped r8 argument. After the card and brief fixes, wave 2 passed
  47 / 48 in about 5 minutes at 16 jobs.
- Judge all kernels in one replay run over the concatenated case files (133 functions in 10 s), not one process per
  function.
- Virtual calls: the probe `p_vsnap.js` hooks the instruction before `call [rax+0x10]` and sends rcx..r9; rows carry
  `mode: "vcall"` and the judge compares the qword at rdx.
- Callback curves (kind 6/7): the kernel sets `USED = [...]` to name the CURVE slots it builds (p0 is a vtable or a
  script object).
- WEAK passes: check the decompile. A kernel that returns a literal must match a literal in the C.
