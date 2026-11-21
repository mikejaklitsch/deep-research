# Brief: translate one EU5 converter lambda into a Python kernel, judged by live replay
Task line gives ADDR (hex, no 0x, e.g. 148227680). Work in ~/tools/eu5re. The replay tool is the only judge:
do not argue with it, change the code.

## Look (nothing else)
`rk -t eu5-1.4.9 nav card ADDR` : kind, the p values it must return, captured cases, callees, the decompile.
Do NOT read callee decompiles. Unlabelled callees are called in the kernel with x.call; the real code runs.
If kernels/k_ADDR.py exists, it is an earlier attempt and translate/ADDR.md says what failed: fix it.

## Write kernels/k_ADDR.py (one Bash heredoc)
First line `# ADDR: <one line: what the p values are, in plain words>`. Then:
```
from lib import *
def run(x, a):
    ...
    return [p0, p1, p2, p3, p4]      # the CURVE passed to FUN_141b82b60; unused ones 0
```
- The lambda ends with `FUN_141b82b60(param_2, target, CURVE, ...)`. CURVE is a stack array: CURVE[0..4] = p0..p4.
  Return those five values. Translate only the code that computes them, in the decompile's order.
  Ghidra splits stack arrays: a local declared after the array can be one of its slots (see the NOTE on the card).
  Never drop a branch as "dead": if the C writes a value, translate it.
- Arguments: param_1 = `a.obj`, param_2 = `a.out`, param_3 = `a.param3` (so `*param_3` = `x.q(a.param3)`),
  param_4 = `a.param4`, param_5 = `a.stack[0]`, param_6 = `a.stack[1]`.
- The card marks typed pointer steps: `plVar7 + 0x1b0/*= +0xd80 bytes*/` means read at byte offset 0xd80. Use the byte value.
- Pass any exe address (0x14...) through `x.g()`, also as a call argument or a table base: `x.call(F, x.g(0x14fb210d8))`, `x.b(x.g(TABLE) + i)`.
- Ghidra can drop register arguments. If a callee's disassembly reads r8 or r9 before it writes them, pass the value the lambda left there (`rk -t eu5-1.4.9 dis around <callee> -n 30`).
- Read a global only on the path where the C reads it; an eager read is reported as missing_input.
- Memory by address, like the C: `*(longlong *)(p + 0x50)` = `x.q(p + 0x50)`; int = `x.d`, short = `x.w`
  (all signed), char/byte = `x.b` (0..255). `plVar6[0x1a2]` on a longlong* = `x.q(plVar6 + 8 * 0x1a2)`;
  on a short* (`param_4 + 4`) the offset is 2 bytes per step.
- Globals: `lRam000000014fb1f2b0` = `x.q(x.g(0x14fb1f2b0))`; `iRam0000...` = `x.d(x.g(...))`;
  a bare address used as a pointer `(longlong *)0x14fb292c8` = `x.g(0x14fb292c8)`.
- Calls `FUN_14xxxxxxx(a1, a2, a3)`: `rax = x.call(0x14xxxxxxx, a1, a2, a3)`; 5th and later args: `stack=[a5, a6]`.
  An out-buffer argument (`alStack_170`, `&local`): `buf = x.alloc(0x200)`, pass `buf`, read it after with `x.q(buf)`.
  A char/bool result: `rax & 0xff`. Virtual calls `(**(code **)(*p + 0x60))(p)`: `x.call(x.q(x.q(p) + 0x60), p)`.
  Never call FUN_141b82b60.
- Ints: Python ints are unbounded. Wrap like C: `s64(v)` signed, `u64(v)` unsigned (ulonglong / unsigned compares).
  `SUB168(ZEXT816(a) * ZEXT816(b), 8)` = `hi_u(a, b)`; with SEXT816 = `hi_s(a, b)`. `/` on ints = `cdiv(a, b)`
  (C truncation); `>>` on an unsigned value: `u64(v) >> n`; on a signed one: `s64(v) >> n`.
- Named idioms from lib (use them only when the block matches exactly; else translate literally):
  `from_1e5(v)` (1e5 value to 2^30), `mul_1e5(a, b)`, `mul_fx(a, b)`, `div_fx(a, b)`, `to_1e5(v)`. `FX` = 1.0.

## Test (repeat up to 8 times)
`cmd.exe /c "C:\Python312\python.exe $(wslpath -w win/replay.py) C:\Users\Mjaklitsch\AppData\Local\Temp\mnt_cap\cases\ADDR.jsonl $(wslpath -w kernels) C:\Users\Mjaklitsch\AppData\Local\Temp\mnt_cap\k_ADDR.json --only ADDR" 2>&1 | tail -3`
The cases are frozen game snapshots: no game is needed. Prints `ADDR PASS n/n` or `ADDR FAIL m/n ... err ...`.
`missing_input ADDR` = your kernel read memory the real code never read: a wrong offset or base. Fix it.
`WEAK constant p[i]` after PASS = that p had one value in every case, so the cases cannot prove the branch logic
for it. Keep the literal translation of every branch anyway and name the WEAK p in your report. On FAIL read the fails:
`python3 -c "import json;print(json.load(open('/mnt/c/Users/Mjaklitsch/AppData/Local/Temp/mnt_cap/k_ADDR.json'))[next(iter(json.load(open('/mnt/c/Users/Mjaklitsch/AppData/Local/Temp/mnt_cap/k_ADDR.json'))))])"`
`want` = the real p values (only the ones the kind uses), `got` = yours. Compare by hand, fix, rerun.

## Report
Write translate/ADDR.md (heredoc): first line `ADDR PASS n/n` or `ADDR FAIL m/n`, then under 6 lines:
the p values in game words (which object S or param is, which fields, which callees), and anything unclear.
Reply with ONE line only: the first line of that file.
