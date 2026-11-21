# Typed view of Napoleon.exe (struct + field names on Ghidra output)

`ntw-nav show ADDR` prints the typed decompile from ~/ghidra_ntw/out_typed when one exists (`--raw` for plain Ghidra).
All names are UNVERIFIED unless the source fact was MEASURED; `_q` names are low-confidence guesses.

Pipeline (`tools/typed_build.sh` reruns it all; the shared Ghidra project is opened -readOnly, nothing is saved):
- raw/*.tsv: field facts harvested by scouts from notes, DLL, sim, deep notes (brief re/briefs/fields.md).
- tools/fields_merge.py -> fields.tsv (best fact per struct+offset; conflicts.txt lists disagreements). Gun inherits Soldier fields < 0x200.
- tools/vtables.py -> sigs_vtable.tsv: methods of known class vtables (map in the script). Soldier = any battle body (man, horse, gun, limber).
- sigraw/*.tsv: "function takes object" facts from notes (brief re/briefs/sigs.md). Agreement with vtables: 32/36.
- tools/type_infer.py: offset-pattern guesses; used only for Unit and Group (Soldier guesses were wrong half the time).
- tools/sigs_merge.py -> sigs.tsv (vtable > notes > infer). ~/tools/ndec-typed runs gscripts/DecompileTyped.java.
- tools/type_prop.py -> sigs_prop.tsv: types carried through calls (typed argument -> callee slot, typed assignment -> callee return);
  unanimous votes only. Agrees with vtables 28/29 and notes 159/174.
- Every decompiled function that reads ECX gets an explicit untyped this, so callers show the ECX argument.
- verified.txt: fields with a high-confidence fact from the DLL (read in the live game).
Hands-off growth: `tools/typed_loop.sh ROUNDS NAME_FUNCS` (background; one line per round): propagate, function-based naming
wave (re/briefs/fieldfn.md, 3 functions per scout, picked by tools/fields_fnwave.py), rebuild, measure. A full rebuild of ~4,300 functions takes ~3 min.
Fixes: add lines to manual.tsv (fields) or sigs_manual.tsv (addr<TAB>this|N<TAB>Struct), then rerun typed_build.sh.
