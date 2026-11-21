#!/bin/bash
# usage: decomp.sh DEPTH MAX 0xaddr [0xaddr...]   -> ~/ghidra_proj149/tree/f_<addr>.c + calls.tsv, then annotates
d=$1; m=$2; shift 2
MAXMEM=12G ~/tools/ghidra_12.1.4_PUBLIC/support/analyzeHeadless ~/ghidra_proj149 eu5 -process eu5_1119.exe -noanalysis -readOnly \
  -scriptPath ~/tools/gscripts -postScript DecompileTree.java ~/ghidra_proj149/tree $d $m "$@" 2>&1 | grep -E "decompiled|FAILED|no function|ERROR" 
python3 ~/tools/eu5re/annotate.py ~/ghidra_proj149/tree
