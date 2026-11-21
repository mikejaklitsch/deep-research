# Frida hooks and checks

Frida runs under Windows Python (`C:\Python312\python.exe`, frida 17). Read `best-practices.md` (Frida, Sampling) first.

## Run

```
/mnt/c/Python312/python.exe run_hook.py 'C:\Users\...\Temp\mnt_cap\cap.jsonl' --no-capture    # background
echo 'load C:\...\mnt_cap\p_gate.js|C:\...\mnt_cap\gate.jsonl' > /mnt/c/.../mnt_cap/cap.jsonl.cmd
pdx-game run-to +1m
echo unload > .../cap.jsonl.cmd        # or: stop (flush, detach, exit)
```

- One attach per game session. Load and unload probes through the command file.
- `load <probe.js>|<out.jsonl>|<handler.py>` (SUL `tools/ai_build_sim/hook/run_hook.py`): a payload `{freeze: row}`
  goes to `handler.handle(row)` while the probe's thread waits; then the runner posts `go<tid>`. A payload
  `{check: {seq, ...}}` completes that row. Used by the snapshot probe (`live-replay-judge.md`).
- Put probe scripts and output in a scratch folder (`%TEMP%\mnt_cap`). Probes send `{rows: [...]}`; the runner writes
  one JSON line per `send()`.
- Before a hook goes on a new site, disassemble it live (`templates/live_disasm.js`) or with `disasm.py`.

## Write a probe

Start from `templates/probe_onenter_flush.js`:

1. Hook the function entry with onEnter only. Store the identity of the candidate per `this.threadId`; flush the
   previous record of that thread first.
2. Hook instruction addresses inside the function with onEnter. Read registers (`this.context.rbp`, `rax`) and memory.
   Push events into the current record.
3. Read a value after a call by hooking the next instruction, not with an onLeave.
4. Cap the rows (about 3,000 per event) and flush on a 5 s timer.

EU5 engine string (16 bytes): tag byte at +15. Tag `& 0x80`: heap, pointer at +0, length at +8. Otherwise inline,
length `tag & 0x0f`. Free a heap string with the engine free when the tag has 0x80 and not 0x40.

## Capture the engine's own breakdown (EU5)

The AI scorers write a text breakdown into a string argument only when the `ai_debug` flag is set and the argument is
not null. `scorer_hook.js` sets `ai_debug` and `GameStateTick.ForceSerial`, passes a zeroed 16-byte string in the
argument slot (onEnter, through `rsp`), reads it in onLeave and frees it. The breakdown is ground truth for every term.

## Check the results

1. Parse rows into records (SUL `tools/ai_build_sim/parse.py`).
2. Recompute each value from the decoded formula and compare with the engine's number (`verify.py`). Report the share
   within a tolerance and the largest error, per term.
3. Look at the failing rows first. They show the branch the port misses. Add an event at that branch and capture again.
4. For pure functions, move the check to the emulator (`emulate-pure-functions.md`): log inputs and outputs live, then
   replay them through the engine code offline.

## Timing and counting

- Call counts and threads: `templates/probe_count_calls.js`, `bench/counter.js`.
- Engine time of a call: `bench/timer.js` (QueryPerformanceCounter at entry and exit). SUL `tools/frida_bench/README.md`
  has the method: run time = command time - description pass - an empty command.
- Profiler rows and Frida times differ: Frida-timed run time was 1.6 to 10 times below the profiler for 21 systems.
