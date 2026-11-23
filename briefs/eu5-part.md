# Scout brief: one part of a long function (eu5.exe 1.4.9, x64, Ghidra C)
Task line gives: ADDR N (hex ADDR, no 0x; part number N). Other scouts read the other parts.
1. `rk -t eu5-1.4.9 nav card 0xADDR` (callers, callees, KNOWN lines) and `rk -t eu5-1.4.9 bench fstrings 0xADDR` (breakdown strings).
2. `rk -t eu5-1.4.9 nav show 0xADDR --part N`. Its first line gives the line range (`lines L1-L2 of T`). Read the same range in `~/ghidra_proj149/tree/f_ADDR.ann.c` (defines named there), for example `sed -n 'L1,L2p'` on that file. If the .ann.c is missing, name globals with `rk -t eu5-1.4.9 eu5 defines | grep -i <hex>`.
Callee comments /*? ...*/ are unverified guesses; /*U*/ = unread. Defines are 1e5 fixed point (120000 = 1.2); AI values are 2^30 (0x40000000 = 1.0); `x + 0xb504f333U < 0x16a09e667` is an overflow guard, not a rule; pointer math counts elements (the .ann.c marks `/*= +N bytes*/`).
Notes, max 15 lines:
ADDR pN | what this part does (under 25 words) | H/M/L
- terms: breakdown strings used in this part and the value each one labels
- cond: key branch conditions in plain words
- const: defines (NS.NAME) and literals, with their fixed-point meaning
- calls: important callees and why
- writes: fields or out-parameters set and to what
- lead: anything that looks like an AI scoring rule or gate; omit if none
Write the notes to `/mnt/c/Users/Mjaklitsch/Documents/Deep Research/work/eu5-1.4.9/scouts/parts/ADDR_pN.txt` with one Bash heredoc (`mkdir -p` its folder first; designated output).
Reply with ONE line only: `ADDR pN done` plus ` LEAD: <under 15 words>` if there is a lead. No other text.
