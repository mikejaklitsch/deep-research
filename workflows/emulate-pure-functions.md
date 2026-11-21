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
`.rdata` and code are fine: the whole image is mapped. For code that reads game state, use
`win/live_emu.py` (no rk command yet) or snapshot cases with `rk judge run` (`live-replay-judge.md`).
