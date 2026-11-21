# Find the code

## From a string

1. `rk -t eu5-1.4.9 scan refs "Producing Input Goods Shortage" "Per capita factor"`: each site and its function.
   A function that references several strings of one feature is usually the one you want.
2. 32-bit (NTW): `rk -t ntw-1.3.0 scan refs "battle_script"` (the string VA as an immediate).
3. Decompile the function (`rk ghidra tree 1 20 0x...`, then `rk annotate files OUT`) and read the `.ann.c`.

Debug strings, tooltip keys, log lines, console command names and Lua binding names are all good anchors.

## From a define (EU5)

- `rk -t eu5-1.4.9 eu5 defines AI_BUILDING_PROFIT_THRESHOLD`: the global's address.
- `rk -t eu5-1.4.9 scan refs 0x14fb7f420`: every reader.
- Registration pattern in 1.4.3+: `lea rdx,[NS]; lea r8,[NAME]; lea r9,[VALUE]; jmp`. Up to 1.4.1 it went through
  `CDefineRegistryHelper_<NS><NAME>` RTTI vtables (`rk eu5 define-value NS NAME` finds both: globals and vtable slots).
- Hidden defines (registered, not in the vanilla files): `rk -t eu5-1.4.9 eu5 hidden-defines`.

## From a C++ class

- `rk ghidra vtable .?AVCClassName@@ 20` (x64) or `rk rtti vtable NAME`, `rk rtti owner ADDR`: class to vtable,
  address to class.
- `rk rtti owner ADDR`: which vtables hold a function.
- NTW: `rk -t ntw-1.3.0 rtti vtable NAME` lists the entries; `rk -t ntw-1.3.0 ghidra decompile ADDR...` decompiles them
  (`rk ghidra vtable` is x64 only).

## From a struct field (no xref)

1. `rk -t ntw-1.3.0 scan ops 0x280cc` or `rk scan grep REGEX OPCODE...`: every instruction with that offset.
2. Keep the hits that also touch a neighbouring field written together with it.
3. `rk -t ntw-1.3.0 scan entfield PTR FIELD...`: reads through a loaded pointer.
4. Callers: `rk scan callers ADDR...` (E8/E9), `rk scan anyrefs ADDR...` (also stored pointers). Ghidra may lack the function: start at int3 padding.

## From a live call

- `bench/ctor.js`: caller backtraces of a function on the running game.
- `bench/sampler.js` + `stacks.py`: sample stacks, diff slow against fast.
- NTW: `hooks_cov.c` lists the functions that ran in each 5 s window (`workflows/native-dll-hooks.md`).

## From a Lua or GUI binding

- NTW: `rk -t ntw-1.3.0 scan luareg` dumps every `{name, fn}` table; the wrapper usually jumps to the implementation.
- EU5 GUI data functions: pp-engine-research `re/gui_name.py` (no rk command yet).
