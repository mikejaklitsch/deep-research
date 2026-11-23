# Best practices

Rules learned on EU5 1.3.11 to 1.4.9 and NTW 1.3.0.0. Each rule cost a crash, a hang or a wrong result once.

## Method

- Read the code first, then check it on the game. Do not fit rules to lab data or measured tables. A fit misses rules
  the code makes plain, and it can leave a gap no fit closes.
- Finish the investigation. Before you report an unknown, ask if Ghidra, Frida, the emulator or a game run can answer
  it. If one can, run it.
- Before you call a function or rule unknown, search the existing notes for its address and behaviour.
- Mark every guessed or fitted value UNVERIFIED where you define it. Other work builds on it as fact.
- Instrument every candidate hook in one probe set before you ask for a game run. One run, wide sweep.

## Static analysis

- A large x64 exe (EU5, 270 MB): import with `-noanalysis`. `rk ghidra decompile` and `rk ghidra tree` create functions on demand.
  Full analysis is fine for a small exe (Napoleon.exe, 17 MB).
- One JVM run per batch. `rk ghidra tree` decompiled 69 functions in 46 s; one call per function costs a JVM start each.
- Use `-readOnly` for every session that only reads. Wrap writing sessions on a shared project in `flock` (NTW uses
  `~/ghidra_ntw/.ndec.lock`). Two writers on one project corrupt it or fail.
- x64 function bounds come from `.pdata`. Follow chained unwind info to the primary entry (`rk pe funcof`).
- A struct field with no xref: scan `.text` for the displacement (`rk scan ops`, `rk scan grep`, `rk scan offset`),
  intersect with fields written together, then find callers with an E8 rel32 scan.
- Ghidra misses small handlers. Disassemble from the int3 padding before the code.
- Fast scans in Python (numpy over `.text`) beat Ghidra for xrefs: `rk scan refs` takes about 9 s on eu5.exe.
- Do not name a script `dis.py`. It shadows the standard library `dis` module.
- Annotate decompiles with define names and strings (`rk annotate files`). Raw `DAT_14fb7f418` hides meaning.
- EU5 defines are 1e5 fixed point (1.2 reads 120000). Map them through the registration code, not by guess.
- Slot offsets repeat across blocks (NTW kv blocks share offsets). Trace the base pointer before you name a field.
- Ghidra pointer math counts elements: `plVar7 + 0x1b0` on a `longlong *` is byte offset 0xd80, `param_4 + 4` on a
  `short *` is byte offset 8. `rk eu5 card` marks each one (`/*= +0xd80 bytes*/`). This was the main translation error.
- Ghidra can drop register arguments. If a callee reads r8 or r9 before it writes them, the caller passes a value.
- Modifier type ids live in ushort globals that the registrar 0x144cca9c0 fills. `rk eu5 modifier` names all 731 of
  them, and `rk annotate files` uses those names. Strings in .rdata tables (ptr, len) have no code xref; search for the pointer itself.

## Frida (live game)

- Never call engine functions from inside a hook. The EU5 database getter `FUN_14035c4d0` takes a TLS read lock and
  deadlocked the game while the hook held the Frida script lock. Hooks read registers and memory only.
- One onLeave listener per function across all loaded scripts. A second onLeave on the same function silently stops
  every onLeave on it. Give a function an onLeave in one script only.
- Prefer onEnter hooks at instruction addresses inside the function. Keep per-thread state; flush the previous record
  of a thread when that thread enters again. Add a `setInterval` flush every few seconds.
- A hook site needs at least 5 bytes with no jump target inside them. A jump target at the first byte is fine. Check
  the site with `live_disasm.js` or `rk dis around ADDR` first.
- Tooltip-only code runs only while a tooltip shows. Do not use a tooltip path as a gate or an event trigger.
- Attach once per game session. A second attach and detach after a capture killed EU5 1.3.11. Load more probes into
  the same session (`rk -t TARGET frida run` starts it; the runner's `load` command, `Handle.load` in
  `rekit.frida`, adds scripts).
- The forced debug breakdown (text capture) needs `GameStateTick.ForceSerial` set: a breakdown built on many threads
  crashed the game. Text capture also crashed 1.4.6 once even when serial. Run it only on a game you can lose, with saves.
- For very hot hooks, write the hook in C (Frida CModule) so game threads never wait on the JS lock
  (template `rekit/frida/templates/cmodule.js`).
- Send 64-bit values as strings (`readS64().toString()`). JS numbers lose precision above 2^53.
- Pick RVAs by module size or md5, and refuse to hook an unknown build.
- Console `run` (`pdx-game effect`) first builds a text description of the whole script. Time engine work with
  `QueryPerformanceCounter` hooks (`bench/timer.js`), not wall clock.
- A live memory write is a fast A/B test (for example a goods field flip). Write it from the probe, record before and
  after, and restore it.

## Sampling

- A check needs a few thousand rows that cover every branch, not hundreds of thousands.
- Cap probes at about 3,000 rows per event. Run short game spans (one to three game months).
- For recursive or very hot functions, sample (one tree in N) and cap total rows.
- Do one wide sweep at the end only, to confirm the finished port.

## Ports and emulation

- Test a port of a pure fixed-point function against the engine's own code in the emulator (`rk emu call`, library `rekit.emu`), with captured
  and random inputs. No game run. 10k calls take under a second.
- Only code that reads no runtime globals, TLS or heap gives the engine's answer in the emulator. Pointer captures
  from a live game are not valid there.
- Match the engine's integer rounding exactly (`workflows/port-fixed-point.md`). Float ports agree to about 1e-5 only.
- Code that reads game state: replay it in unicorn on game memory (`workflows/live-replay-judge.md`).
- Freeze the thread at capture time and snapshot the pages the real code reads. Do not replay later from live memory:
  state drift made a live judge accept a wrong kernel. A snapshot replay needs no game and has no drift.
- Live cases only (no snapshot): keep the game paused for the whole replay, inside the same game day as the capture.
  A month tick between them drops the match rate sharply.
- A replay case needs the whole stack of the thread, from rsp to the stack top. EU5 lambdas read an evaluation
  context on their callers' frames.
- Unicorn 2.1 has no AVX. The AVX shim is `rekit/emu/avx.py`: it emulates the `vmov*` moves and `vzeroupper` that the
  game uses. `live_emu.py` (no rk command yet) emulates them too.

## Agents

- Haiku scouts are honest but misattribute (one matched a constant by slot offset alone). Use them to gather and read;
  judge their output by machine checks or quoted lines, never by their own claims.
- Scouts write results to files and reply one line. Launch prompts point at a brief file.
- An agent-written kernel is accepted only by a replay judge (NTW `rk kloop` and `rk replay`, EU5 `rk judge run`).
- A WEAK pass (a p value that is the same in every case) proves nothing about that value. Get cases that reach the
  other branch, or read the translation against the C.
