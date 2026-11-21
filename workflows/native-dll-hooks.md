# Native DLL hooks (NTW, 32-bit)

Napoleon.exe has no Frida setup. A DLL loaded from the game's own Lua patches the exe. Source:
`~/ntw-ai-bridge/dll/ai_bridge.c`; design: NTW Research `ai-bridge.md`.

## Get code into the process

1. The advice sandbox runs `data/battle_scripted.lua` in every battle. One appended line: `pcall(require, "data.ai_bridge_loader")`.
2. The loader calls `package.loadlib("data\ai_bridge.dll", "ai_install")`.
3. `ai_install` pins the DLL (`GetModuleHandleEx` with the PIN flag). The game unloads DLLs between battles, but the
   patches stay. If the patch is already there, re-aim the old stub at the current handler.

Build: `~/tools/zig-linux-x86_64-0.13.0/zig cc -target x86-windows-gnu -shared -O2 -o ai_bridge.dll ai_bridge.c`.

## Patch kinds

- Rebase every address: runtime = preferred VA - 0x400000 + `GetModuleHandleA(NULL)` (ASLR is on).
- Patch site: compare the original bytes first; refuse and log when they differ (another exe version). Write an E8 to
  a stub, NOP the rest, `VirtualProtect`, `FlushInstructionCache`.
- Call retarget: at an E8/E9 site, check that it calls the expected target, then change only the rel32. Keep a table of
  stub to original, so a recorder can name the function a hook stands for.
- Vtable slot swap: check the slot holds the expected function, then write the new pointer.

## Coverage and recording

- `hooks_cov.c`: an int3 on each listed function entry. A vectored exception handler restores the byte, records the hit
  and resumes. Every 5 s a writer starts a new window and re-arms. Output `ai_cov.txt`. Function list from
  `ExportFunctions.java`.
- `hooks_rec.c`: records calls of listed functions (spec from `rk -t ntw-1.3.0 rec spec ADDR...`): inputs at entry, outputs at exit,
  a basic block mask, callee calls and memory ranges. Replays of these records judge translated kernels
  (`rk kloop`, `rk replay`). Block starts from `BlockStarts.java`.

## Rules

- Run the game through the lock: `~/ntw-ai-bridge/tools/game_lock.sh <cmd>`. One lab or DLL staging at a time.
- Do not import `tools/*_lab.py` to read a constant. Labs launch the game at import time. Use grep.
- Lua in Napoleon uses `LUA_NUMBER = float`. Push numbers from C as float; integers are exact up to 16,777,216.
