# Emulate pure functions

`rk emu call` and the library `rekit.emu` (Image backend) map eu5.exe into unicorn and run one function with Win64
arguments. Use them to test a Python port against the engine's own code, with no game run. 10k calls take under a second.

## Use

```
rk -t eu5-1.4.9 emu call 0x1482534d0 ARG...    # integer args only; prints the return value
cd "/mnt/c/Users/Mjaklitsch/Documents/Deep Research" && ~/.local/share/rekit/venv/bin/python - <<'EOF'
from rekit.emu import for_target
e = for_target("eu5-1.4.9")              # Image backend
obj = e.alloc(16, qwords=[0, K])          # lambda object: vtable slot at +0, captures at +8, +0x10 ...
out = e.alloc(8); x = e.alloc(qwords=[value])
e.call(0x1482534d0, obj, out, x)      # rcx, rdx, r8, r9; more arguments: stack=[...]
print(e.q(out))                       # or the return value of e.call (rax)
EOF
```

- Reset the heap per call (`e.reset_heap()`) when you run thousands of calls.
- `call(..., limit=2_000_000)` stops runaway code (it raises `NoReturn`). An error names the faulting RIP: that is a
  global, TLS or heap read.

## Test a port

1. Capture inputs and outputs live with a probe at the function (`frida-hooks.md`). Keep raw 64-bit values as strings.
2. Replay every captured input through `e.call`. The emulator must match the capture exactly. This proves the setup.
3. Run the Python port on the same inputs and on random inputs over the full range (negative, zero, huge). Compare
   with the emulator bit for bit. Fix the port until all match.
4. Pointer captures (a lambda that holds an object pointer) do not work offline. Test those functions on snapshots of
   game memory (`live-replay-judge.md`).

## Judge a port with rk judge fn

Steps 2 and 3 above as one command. Write the port as a kernel that declares the function's inputs and outputs, then
let `rk judge fn` build random cases on the exe image, run the real function and the kernel on each, and give one
verdict:

```
rk -t eu5-1.4.9 judge fn 0x14819b1a0 tests/golden/judge_fn/k_14819b1a0.py --cases 1000 --mutants
14819b1a0 PASS 1000/1000 distinct 906 (min 500)
mutants: 4/4 killed
```

- `ARGS = [Out(8), I64(lo, hi), Block(I64(...), ...)]`: values, pointers to fresh blocks, output buffers (0xcc filled).
  `DEFINES = {va: I64(lo, hi)}` seeds the defines the function reads. Any spec can be `lambda c: ...` (c.rnd, c.x, c.v).
- `STUBS = {callee_va: lambda x, a: ...}` replaces a callee by `ret` and supplies its result (cost tables, flags).
- `OUT = [Mem(0), Ret(8)]`; `run(x, a)` returns `None` for an output the function leaves unwritten.
- `MIN_DISTINCT`: fewer distinct outputs over the cases gives WEAK (the cases did not exercise the port).
- Cases the real call cannot finish are reported as `invalid` with the reason (a loop, a random pointer, a jump into
  data): if most cases are invalid, declare more of the memory layout.
- The emulator now has a scratch TEB (`__chkstk` needs no stub), flushes unicorn's code cache on `write` and `alloc`
  (a stub rewritten at a reused heap address runs its new bytes; raw `u.mem_write` does not flush), and raises
  `NoReturn` when a call hits `limit` instead of returning silently.

## Limits

Only code that reads no globals written at run time, no TLS and no heap gives the engine's answer. Constants in
`.rdata` and code are fine: the whole image is mapped. For code that reads game state, use
`win/live_emu.py` (no rk command yet) or snapshot cases with `rk judge run` (`live-replay-judge.md`).
