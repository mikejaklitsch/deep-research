# Live replay judge (EU5)

`emu.py` runs pure functions only. Most engine code reads game state: pointers, heap objects, TLS. This kit runs that
code in unicorn over the memory of the running eu5.exe. It judges Python kernels that agents write from the
decompile: the real function and the kernel run on the same memory, and their results must match bit for bit.

The kit is the EU5 port of the NTW kernel loop (`~/ntw-ai-bridge/tools/kloop.py`, `re/briefs/translate.md`). NTW
replays recorded callee results. Here the callees run for real on game memory, so they need no recording.

First target: the AI converter lambdas (called at 0x147f9c801). Each lambda builds a curve (kind, p0..p4, 2^30 fixed
point) and passes it to the converter builder `FUN_141b82b60`.

## Files

All in `~/tools/eu5re` (copies in `tools/eu5re/`). Edit the source, not the copy.

| File | What it does |
|---|---|
| `win/live_emu.py` | `Live()` attaches to eu5.exe; `Frozen` serves the pages of a snapshot; `ctx()` gives a fresh emulator |
| `win/snap_handler.py` | Runner handler: runs the real lambda on the frozen game and saves every page it read |
| `win/replay.py` | The judge. Runs the real lambda per case, then the kernel, and compares |
| `%TEMP%\mnt_cap\p_lsnap.js` | Snapshot capture probe (copy: `tools/eu5re/probes/`) |
| `%TEMP%\mnt_cap\p_lcase.js` | Older live-case probe (copy: `tools/eu5re/probes/`). Use snapshots instead |
| `%TEMP%\mnt_cap\cases\` | One case file per lambda (`<addr>.jsonl`), and `index.json` (kind and p per case) |
| `card.py ADDR` | Compact card for one lambda, about 1k tokens |
| `labels.tsv` | One line per known callee. The card shows these |
| `kernels/lib.py` | Fixed-point helpers from SUL `engine.py`, plus `s64`, `u64`, `cdiv`, `hi_u`, `hi_s` |
| `kernels/k_<addr>.py` | One kernel per lambda: `run(x, a)` returns p0..p4. Example: `k_148236e40.py` (6/6) |
| `briefs/lambda.md` | Translator brief: what to read, how to write the kernel, how to test, how to report |
| `.claude/agents/haiku-translator.md` | Project-local agent. It may write only `kernels/k_ADDR.py` and `translate/ADDR.md` |
| `wave.sh ADDRFILE [JOBS]` | Runs a wave of translators headless and in parallel; prints one summary |

## Setup

- Windows Python `C:\Python312\python.exe` (unicorn 2.1.4, capstone). From WSL: `cmd.exe /c` with `wslpath -w` paths.
- Capture needs game 1.4.9 and the SUL runner `tools/ai_build_sim/hook/run_hook.py`. Replay of snapshot cases needs
  no game.
- Decompiles in `~/ghidra_proj149/tree` (`decomp.sh 1 1 0xADDR` for a missing one).

## live_emu.py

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
2. The runner calls `snap_handler.handle(row)`. It runs the real lambda with `record=True` and adds the pages, the
   image base and the TEB to the row. Then the runner posts `go<tid>` and the thread goes on.
3. onEnter at 0x147f9c834 (after the call) sends `{check: {seq, kind, p}}`: the curve the game built. The runner
   completes the row with it.

Load it with the handler form of the runner command:
`load C:\...\mnt_cap\p_lsnap.js|C:\...\mnt_cap\lsnap.jsonl|C:\...\eu5re\win\snap_handler.py` (`frida-hooks.md`).
Then split the rows into `cases/<addr>.jsonl` and write `cases/index.json` for `card.py`. No script does this yet.

Live cases (`p_lcase.js`) keep only the stack and read the rest from the game at replay. They need the game paused
during the replay, inside the same game day as the capture. State drift makes them unreliable (see Findings).

## Judge

```
cmd.exe /c "C:\Python312\python.exe $(wslpath -w win/replay.py) C:\...\mnt_cap\cases\ADDR.jsonl $(wslpath -w kernels) C:\...\mnt_cap\k_ADDR.json --only ADDR"
```

- The judge reads snapshot rows (`pages`, `base`, `teb`) or live rows. `--truth-only` checks the emulator against the
  capture before any kernel work.
- Truth: the real lambda runs with the captured registers and stack. A peek stop at `FUN_141b82b60` reads the CURVE
  (r8): kind and p0..p4. Then `k_<addr>.py run(x, a)` runs on a fresh emulator with the same memory.
- The kernel must return the p values that the kind uses (`USED` in `replay.py`). Unused values are ignored.
- Output: `ADDR PASS n/n kind K capture_match m/n`, or `FAIL` with up to 3 fails (`want`, `got`) in the JSON.
- `missing_input`: the kernel read a page that the real code never read. The offset or base is wrong.
- `WEAK constant p[i]` after PASS: that p had one value in every case. The cases cannot prove the branch that sets it.
- `capture_match` compares the converter built in the emulator with the captured one. It is a setup check only.

## Translation loop

1. `card.py ADDR`: kind, case p values, labelled callees, and the decompile with locals dropped and fixed-point
   magic constants named. A NOTE says that Ghidra splits stack arrays (`alStack_170[3]` is `lStack_158`).
2. The translator follows `briefs/lambda.md`. It calls callees with `x.call` and does not read their decompiles.
   It translates every branch, and never drops one as dead.
3. `wave.sh ADDRFILE [JOBS]` in a background Bash call (one notification per wave). It skips addresses whose
   `translate/ADDR.md` says PASS. `TIMEOUT` sets the time per task (default 900 s).
4. The lead reads the FAIL and WEAK reports, adds labels for callees that come up often, and runs the next wave.

A PASS is the judge's result, not the agent's claim. For another call site, write a probe that freezes the thread
and sends the registers and the whole stack at the call, then change `Args` and the stop address in `replay.py`.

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
