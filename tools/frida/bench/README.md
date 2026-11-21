# Frida-timed system benchmarks (EU5 1.4.6)

These tools measure the real run time of mod script on a paused live game. They read engine timers with Frida.
pdx-maint notes: see topic `performance` (2026-11-01).

## Why the console alone gives wrong numbers

`pdx-game effect` runs script through the console command `run`. The console makes a text description of the
whole script before it runs it (the tooltip code, `CJominiEffectDescriptionVisitor`). That description pass:

- walks every loop and evaluates every `if` limit, for every target;
- applies `set_local_variable`, but skips `change_local_variable`, `round_variable` and remove effects
  (their describe method returns 0), so later limits can read stale values and describe the wrong branch;
- stores all descriptions in one list whose append copies the whole list (quadratic cost).

Normal on_action and event ticks do not run this pass (counted with Frida over one game month: 0 calls).
So the console wall time = description + run + about 80 ms of fixed overhead.

## Method

`timer.js` times two engine functions with QueryPerformanceCounter:

- `0x97c5c60`: the console command (whole call)
- `0xef21e0`: the description pass

Run time = command time - description time - command time of a trivial effect.
The RVAs are for eu5.exe md5 84a11bed (1.4.6). A new build needs new RVAs.

## Files

| File | What |
| --- | --- |
| `bench2_gen.py` | writes one benchmark script per system and `meta.json` (per-month factors) |
| `bench4.py` | runs the scripts with `count.py` + `timer.js` attached; sizes repeat counts to about 1 s of work |
| `bench4_report.py` | run time vs description vs profiler, ms per game month |
| `prof_systems.py` | profiler ms per month for the same systems, from a `profiling_roots.csv` |
| `count.py` | Windows side: holds a Frida session; start/stop marker files select the windows |
| `counter.js`, `ctor.js` | call counts per function; caller backtraces |
| `sampler.js`, `sample.py`, `stacks.py` | stack sampler and slow-vs-fast stack diff |
| `vtname.py`, `rtti.py`, `fnof.py`, `fstrings.py` | RVA to C++ class (RTTI), class to vtable, RVA to function, strings per function |
| `scan_changed_params.py` | static scan: scripted effect calls that pass a local changed by `change_local_variable` |

The RE helpers use the pp-engine-research kit through `~/pp_ai_run` (a symlink) with `EU5_EXE_TAG=146`.
Ghidra project for 1.4.6: `~/ghidra_proj146`.

## Run

Copy `count.py`, `timer.js` (and the other .js files) to `C:\Users\Mjaklitsch\AppData\Local\Temp\sul_frida\`.
Then, with a paused game:

```
python3 bench2_gen.py <dir>          # benchmark scripts
python3 bench4.py <dir>              # needs Windows Python 3.12 with frida
python3 bench4_report.py <dir> <profiling_roots.csv>
```

`results/` holds the 2026-11-01 run (game at 1338-04, fresh profile of 1337-04 to 1338-04).
