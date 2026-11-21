# Find the code

## From a string

1. `python3 ~/tools/eu5re/xref.py "Producing Input Goods Shortage" "Per capita factor"`: each site and its function.
   A function that references several strings of one feature is usually the one you want.
2. 32-bit (NTW): `python3 tools/ntw/strrefs.py Napoleon.exe "battle_script"` (the string VA as an immediate).
3. Decompile the function (`decomp.sh 1 20 0x...`) and read the `.ann.c`.

Debug strings, tooltip keys, log lines, console command names and Lua binding names are all good anchors.

## From a define (EU5)

- `python3 ~/tools/eu5re/defines.py AI_BUILDING_PROFIT_THRESHOLD`: the global's address.
- `python3 ~/tools/eu5re/xref.py 0x14fb7f420`: every reader.
- Registration pattern in 1.4.3+: `lea rdx,[NS]; lea r8,[NAME]; lea r9,[VALUE]; jmp`. Up to 1.4.1 it went through
  `CDefineRegistryHelper_<NS><NAME>` RTTI vtables (pp-engine-research `re/define_value.py`).
- Hidden defines (registered, not in the vanilla files): pp-engine-research `re/hidden_defines.py`.

## From a C++ class

- `FindVtable.java .?AVCClassName@@ 20` or `bench/rtti.py`, `bench/vtname.py`: class to vtable, RVA to class.
- pp-engine-research `re/fn_owner.py 0xRVA`: which vtables hold a function.
- NTW: `tools/ntw/vtdecomp.py 0xVTABLE N` lists and decompiles the entries.

## From a struct field (no xref)

1. `tools/ntw/opsearch.py Napoleon.exe 0x280cc` or `bytescan.py "regex" opcode...`: every instruction with that offset.
2. Keep the hits that also touch a neighbouring field written together with it.
3. `tools/ntw/entfield.py exe ptr_off field_off...`: reads through a loaded pointer.
4. Callers: `tools/ntw/callers.py` (E8/E9 and absolute pointers). Ghidra may lack the function: start at int3 padding.

## From a live call

- `bench/ctor.js`: caller backtraces of a function on the running game.
- `bench/sampler.js` + `stacks.py`: sample stacks, diff slow against fast.
- NTW: `hooks_cov.c` lists the functions that ran in each 5 s window (`workflows/native-dll-hooks.md`).

## From a Lua or GUI binding

- NTW: `tools/ntw/lua_tables.py` dumps every `{name, fn}` table; the wrapper usually jumps to the implementation.
- EU5 GUI data functions: pp-engine-research `re/gui_name.py`.
