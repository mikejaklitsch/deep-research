# Emulate pure functions

`~/tools/eu5re/emu.py` maps eu5.exe into unicorn and runs one function with Win64 arguments. Use it to test a Python
port against the engine's own code, with no game run. 10k calls take under a second.

## Use

```
cd ~/tools/eu5re && .venv/bin/python - <<'EOF'
from emu import Emu
e = Emu()
obj = e.alloc(qwords=[0, K])          # lambda object: vtable slot at +0, captures at +8, +0x10 ...
out = e.alloc(8); x = e.alloc(qwords=[value])
e.call(0x1482534d0, obj, out, x)      # rcx, rdx, r8, r9; more arguments: stack_args=(...)
print(e.q(out))                       # or the return value of e.call (rax)
EOF
```

- Reset the heap per call (`e.brk = 0x7fe000000000`) when you run thousands of calls.
- `call(..., limit=2_000_000)` stops runaway code. An error names the faulting RIP: that is a global, TLS or heap read.

## Test a port

1. Capture inputs and outputs live with a probe at the function (`frida-hooks.md`). Keep raw 64-bit values as strings.
2. Replay every captured input through `e.call`. The emulator must match the capture exactly. This proves the setup.
3. Run the Python port on the same inputs and on random inputs over the full range (negative, zero, huge). Compare
   with the emulator bit for bit. Fix the port until all match.
4. Pointer captures (a lambda that holds an object pointer) do not work offline. Test those functions on snapshots of
   game memory (`live-replay-judge.md`).

## Limits

Only code that reads no globals written at run time, no TLS and no heap gives the engine's answer. Constants in
`.rdata` and code are fine: the whole image is mapped. For code that reads game state, use `win/live_emu.py`
(`live-replay-judge.md`).
