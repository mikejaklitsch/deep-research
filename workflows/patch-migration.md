# Move to a new game build

Addresses change with every build. EU5 1.4.0 to 1.4.9 moved the scorer from 0x145671100 to 0x147ec6750.

1. Copy the new exe to a new project folder and import it (`ghidra-headless.md`). Keep the old project.
2. Point `eupe.py` `EXE` at the new copy. Rebuild the define map: `defines.py` (writes `defines_<ver>.json`; rename the
   output and the reference in `annotate.py`). The registration pattern changed in 1.4.3; check it still matches.
3. Find each known function again from its anchors: the strings and defines it references (`find-code.md`). Record the
   anchors next to each address in the notes, so the next move is quick.
4. For functions with no anchor, match by code: same size range and the same mnemonic sequence near the old RVA
   (pp-engine-research `re/cmp145.py`). Then compare operands, ignoring RIP-relative, call and jump targets.
5. Hooks: add a version entry keyed by module size (`scorer_hook.js` `VERSIONS`) or check the md5. Keep the old entry.
6. Verify each new address on the live game with a count probe before a full capture.
7. Rerun the checks (`verify.py`) on a fresh capture. Write the new exe map into the findings doc with the date.
