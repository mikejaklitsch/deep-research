# Ghidra headless

`G=~/tools/ghidra_12.1.4_PUBLIC/support/analyzeHeadless`, scripts in `ghidra_scripts/`. `rk ghidra ...` runs them and
takes the project, program, lock and memory from the target file. Set `MAXMEM=12G` for EU5 (`RK_GHIDRA_MAXMEM` for rk).

## Import

```
mkdir ~/ghidra_proj<ver> && cp "<install>/eu5.exe" ~/ghidra_proj<ver>/eu5_<ver>.exe
$G ~/ghidra_proj<ver> eu5 -import ~/ghidra_proj<ver>/eu5_<ver>.exe -noanalysis > ~/ghidra_proj<ver>/import.log 2>&1
$G ~/ghidra_ntw ntw -import ~/ghidra_ntw/Napoleon.exe -overwrite          # small exe: full analysis
```

The program name inside the project is the imported file name. `-process <name>` must match it
(`~/ghidra_proj149` holds `eu5_1119.exe`).

## Decompile

```
# function at each address -> OUT/f_<addr>.c
rk -t eu5-1.4.9 ghidra decompile --out OUT 0x147ec6750
# call tree, depth 2, at most 80 functions, skips files already there, appends calls.tsv
rk -t eu5-1.4.9 ghidra tree --out OUT 2 80 0x147ec6750    # then rk annotate files OUT writes f_*.ann.c
# the function that contains an address
rk -t eu5-1.4.9 ghidra decompile --containing --out OUT 0x147ec8df8
```

Read the `.ann.c` files. Line numbers in them are stable references for notes (for example `f_147ec6750.c:2254`).

## References and structure

- `XrefsTo.java 0xADDR...`: references with containing function (needs analysis; `rk -t ntw-1.3.0 ghidra xrefs ADDR...`).
- `FindRipRefs.java`, `FindStringRefs.java`: work on an unanalyzed x64 program. `rk scan refs` is faster.
- `FindVtable.java .?AVCFoo@@ [n]` (`rk ghidra vtable`): vtable through MSVC RTTI.
- `ExportFunctions.java OUT` (`rk ghidra export`): every function, size and callees (NTW coverage lists).
- `BlockStarts.java OUT 0xADDR...` (`rk ghidra blocks`): basic blocks and call sites (branch coverage for recorders).

## Typed view (NTW)

`DecompileTyped.java OUTDIR fields.tsv sigs.tsv ADDR...` (`rk -t ntw-1.3.0 ghidra typed`) applies struct layouts in a
read-only session, so nothing is saved. `rk -t ntw-1.3.0 typed-build build --out OUT` rebuilds all ~4,300 functions in
about 3 min; `rk -t ntw-1.3.0 typed-build loop --out OUT` runs the naming rounds. Pipeline and confidence rules:
`~/ntw-ai-bridge/re/fields/README.md`.

## Shared projects

- Readers use `-readOnly`. Writers hold a lock: `flock ~/ghidra_ntw/.ndec.lock $G ...` (`rk ghidra` does this for
  every session).
- For parallel writers, use project copies (`~/ghidra_ntw_a`, `_b`).
- Filter the log: `| grep -E "\.java>|ERROR"`.
