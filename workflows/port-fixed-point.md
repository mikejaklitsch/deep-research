# Port fixed-point code (EU5)

Reference implementation: SUL `tools/ai_build_sim/engine.py` (section after `FX = 1 << 30`). Check every port in the
emulator (`emulate-pure-functions.md`).

## Formats

- 1e5: script values, defines, goods amounts, gold. 1.2 is stored as 120000. Products truncate toward zero.
- 2^30 (`FX`): the AI valuation code (curves, discounts, utilities). Saved utility is x 2^30.
- `from_1e5(v, half)`: 1e5 to 2^30, saturating. The rounding bit is 50000 for amounts and 0xc340 for some divisors.
- `to_1e5(x)`: 2^30 to 1e5, rounded.

## Operations and their rounding

| Function | Engine pattern |
|---|---|
| `mul_fx(a, b)` | Split both into high (>> 30) and low parts. Low x low is rounded half up (+0x20000000); the cross terms are exact |
| `div_fx(a, b)` | Low 32 bits of a divided with rounding; the high part through a reciprocal of b, with a correction term |
| `pow_fx(x, n)` | A whole n: repeated squaring with `mul_fx`. Otherwise `exp2(n x log2(x))`. Negative n: the rounded reciprocal |
| `log2_fx(x)` | Degree-5 polynomial on the mantissa in [1, 2), plus the exponent |
| `_exp2_fx(y)` | Degree-5 polynomial on the fraction, shifted by the integer part |
| `_cdiv(a, b)` | C division: truncates toward zero. Python `//` floors. Always use `_cdiv` for engine division |

## Rules

- Copy constants as the hex the disassembly shows (`0x2df3590`), not as decimals you derive.
- Python shifts of negatives floor. Reproduce the engine's sign handling (`+ 0x3fffffff` before `>> 30` for a < 0).
- A large-factor path often exists (`mul_1e5` splits when a factor is above 0xb504f334). Port both paths.
- A float port agrees to about 1e-5. That is fine for analysis, not for a bit-exact check.
