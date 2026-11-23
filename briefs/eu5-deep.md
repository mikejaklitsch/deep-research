# Scout brief: extract the rule from one lead function (eu5.exe 1.4.9, x64, Ghidra C)
Task line gives: ADDR (hex, no 0x) and a hint (what an earlier read thought it does). The hint may be wrong; check it.
1. `rk -t eu5-1.4.9 nav card 0xADDR`: size, callers, callees, KNOWN lines. Quote KNOWN lines; decode only what is missing.
2. `rk -t eu5-1.4.9 bench fstrings 0xADDR`: the strings it references. An AI scorer writes a debug breakdown when the `ai_debug` flag (global 0x14fc20300) is set and its breakdown string argument is not null; each breakdown string names the term computed next to it.
3. The C with defines named: `~/ghidra_proj149/tree/f_ADDR.ann.c` (Read it; over 300 lines, read it in parts with `rk -t eu5-1.4.9 nav show 0xADDR --part N` for the line range). If the file is missing, use `rk -t eu5-1.4.9 nav show 0xADDR --full` and name globals with `rk -t eu5-1.4.9 eu5 defines | grep -i <hex>`.
You may also `nav show` up to 2 callees that decide the outcome. Callee comments /*? ...*/ are unverified guesses; /*U*/ = unread.
Rules for the read: defines are 1e5 fixed point (120000 = 1.2, a product divides by 100000); AI values are 2^30 fixed point (0x40000000 = 1.0). `x + 0xb504f333U < 0x16a09e667` guards a 1e5 product against overflow; the other branch is the same product split in parts, not a different rule. Pointer math counts elements (`plVar7 + 0x1b0` on a `longlong *` is byte 0xd80; the .ann.c marks `/*= +0xd80 bytes*/`). Ghidra can drop register arguments: if a callee reads r8 or r9 first (`rk -t eu5-1.4.9 dis around 0xCALLEE -n 30`), the caller passes a value. Ghidra splits stack arrays: `alStack_170[3]` and `lStack_158` can be one slot.
Notes, max 25 lines:
ADDR | what it does (under 25 words) | H/M/L | hint: confirmed / wrong / partly
- terms: each breakdown string and the value computed for it, as pseudo-code (inputs -> value)
- rule: how the terms combine into the result, and every gate (a condition that skips or zeroes the score)
- const: every define (NS.NAME = global) and literal, with its fixed-point meaning
- inputs: struct fields, modifier ids and globals read, and what they seem to be
- writes: fields or out-parameters set and to what
- callers: who calls it (from the card) and in what context
- open: what would need another read or a capture to settle
Write the notes to `/mnt/c/Users/Mjaklitsch/Documents/Deep Research/work/eu5-1.4.9/scouts/deep/ADDR.txt` with one Bash heredoc (`mkdir -p` its folder first; designated output). The first line must be the `ADDR | ... | H/M/L | ...` line.
Reply with ONE line only: `ADDR done` plus ` RULE: <under 20 words>` if it is an AI scoring rule. No other text.
