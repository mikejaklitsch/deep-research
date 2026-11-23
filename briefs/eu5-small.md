# Scout brief: rough read of small functions (eu5.exe 1.4.9, x64, Ghidra C)
Task line gives one or more ADDRs (hex, no 0x). Output file: `/mnt/c/Users/Mjaklitsch/Documents/Deep Research/work/eu5-1.4.9/scouts/small/FIRST.txt`, where FIRST is the first ADDR.
For each ADDR run `rk -t eu5-1.4.9 nav card 0xADDR`, then `rk -t eu5-1.4.9 nav show 0xADDR`.
If the card's KNOWN block has lines, the function is already described: write `ADDR | known | H | <quote one KNOWN line>` and read nothing more.
Reading the C: `lRam000000014fb7f4c0` is a global at 0x14fb7f4c0. Name globals in 0x14fb0000..0x14fc30000 with `rk -t eu5-1.4.9 eu5 defines | grep -i 14fb7f4c0` (defines are 1e5 fixed point: 120000 is 1.2). `0x40000000` is 1.0 in the AI's 2^30 fixed point. `x + 0xb504f333U < 0x16a09e667` is an overflow guard before a 1e5 product, not a rule. Pointer math counts elements: `plVar7 + 0x1b0` on a `longlong *` is byte offset 0xd80.
One line each: `ADDR | role (under 15 words, concrete) | H/M/L | key evidence (a define, a string, a constant)`. Use "unclear" with L rather than guess.
Write all lines to the output file with one Bash heredoc (`mkdir -p` its folder first; designated output).
Reply with ONE line only: `done N lines` plus ` LEADS: addr, addr` for any that look like AI scoring rules. No other text.
