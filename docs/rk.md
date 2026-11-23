# rk: command line reference

`rk` is the command line for rekit. rekit holds the reverse-engineering tools for the game executables (EU5 and NTW). Each module adds one command group. Run `rk -h` for the group list and `rk GROUP -h` for the commands in a group.

## Targets

A target is one build of one game executable. Each target is a TOML file in `targets/`, for example `targets/eu5-1.4.9.toml`. The file names the exe, its md5, the Ghidra project, and the data folders the modules read. Modules never hard-code paths.

Pick a target with `-t NAME`. If `-t` is missing, rk uses `$RK_TARGET`. Commands that need a target stop with an error when neither is set. Addresses print as lowercase hex with a `0x` prefix. Each result is one line. Errors go to stderr with exit code 1.

## Command groups

Groups appear in the same order as `rk -h`. Each line shows the synopsis and a short purpose.

### targets and target-add

```
rk targets                                  # list the targets and whether each exe exists
rk target-add [--plugin PLUGIN] [--analyze | --no-analyze] EXE NAME   # copy an exe, fingerprint it, import it into Ghidra, write targets/NAME.toml
```

`target-add` writes files and runs a Ghidra import. Use `--no-analyze` to import with `-noanalysis`.

### pe

```
rk pe info                                  # executable facts: path, bitness, image base, size, md5, sections
rk pe funcof ADDR...                        # function entry containing each address
rk pe cstr [-n N] ADDR...                   # C string at each address
rk pe find [--limit N] PATTERN              # addresses of a C string, or of hex:BYTES
rk pe ptrs [--limit N] ADDR...              # where each value is stored as a pointer
rk pe read ADDR N                           # N raw bytes at ADDR
```

### dis

```
rk dis around [-b B] [-n N] ADDR            # instructions around ADDR
rk dis span START END                       # every instruction in [START, END)
rk dis before [-n N] ADDR...                # the N instructions ending at each ADDR
```

`dis around` and `dis before` fail with "no instruction boundary" when ADDR is not an instruction start that linear decoding reaches (for example an operand site from `scan refs` inside an instruction); they then show the instruction that contains ADDR and print one stderr line saying so. `dis span` decodes from START as given and prints a stderr warning when START is not an instruction start.

### ghidra

```
rk ghidra decompile [--containing] [--out OUT] [--force] ADDR...   # function at (or containing) each address, written to OUT/f_<entry>.c
rk ghidra tree [--out OUT] DEPTH MAX ADDR...   # roots and callees, breadth first; appends calls.tsv
rk ghidra typed [--file FILE] [--fields FIELDS] [--sigs SIGS] [--out OUT] [ADDR...]   # decompile with struct layouts applied (read-only, nothing saved)
rk ghidra xrefs ADDR...                     # references to each address (analyzed programs)
rk ghidra blocks OUT_FILE ADDR...           # basic blocks and call sites of each function
rk ghidra export OUT_FILE                   # every function: entry, size, name, flag, callees
rk ghidra vtable NAME [N]                   # vtable slots of an MSVC RTTI class (.?AVName@@), x64
```

### scan

```
rk scan refs [--strict] ITEM...             # code references to addresses or C strings
rk scan callers [-c C] [--no-jmp] ADDR...   # E8 calls and E9 jumps to each address
rk scan ptrs ADDR...                        # aligned pointers outside code, with vtable run and slot
rk scan ops VALUE...                        # instructions with each value as an operand
rk scan grep REGEX OPCODE...                # instructions matching a regex on 'mnemonic op_str', by opcode bytes
rk scan offset [--any] OFF                  # [reg+OFF] writes, or any use with --any
rk scan anyrefs [--strict] ADDR...          # calls, jumps, code references and stored pointers
rk scan entfield [--calls] PTR FIELD...     # reads of [REG + FIELD] after each load of [X + PTR]
rk scan luareg                              # luaL_Reg-style name and function tables in data sections
```

`scan offset` without `--any` lists only writes whose mnemonic is on its write list, so VEX stores such as `vmovdqu [reg+OFF], ymm0` are missed. Use `--any` to see them.

`scan refs` (and the code references in `scan anyrefs`) match bytes, not instructions: on x64 any 4 bytes that would be a RIP-relative displacement to the address count, and on x86 any 4 bytes equal to it. A match can therefore start inside another instruction. Each hit is verified by decoding: the instruction covering the site (found with `dis` resync, else from the function entry) must have the site as its operand field, either a RIP-relative operand or a rel32 branch that resolves to the address (x86: the address shown as an operand of that instruction). Verified hits print as before. An unverified hit is still printed, with a suffix `[unverified: inside MNEM at 0x...]`, `[unverified: MNEM at 0x... has no operand field here]` or `[unverified: no decode]`, and stderr gets one line such as `2 of 22 hits are not instruction operands; --strict hides them`. `--strict` prints verified hits only. `scan callers` and the stored-pointer lines of `anyrefs` are not verified.

### symbols

```
rk symbols get ADDR...                      # symbol at each address
rk symbols list [GREP]                      # every symbol, optionally filtered by a substring
```

### annotate

```
rk annotate files [--force] PATH...         # write a .ann.c next to each f_*.c (a file or a decompile folder)
rk annotate body PATH                       # card view of one decompiled file (callees labelled, magic named)
```

### emu

```
rk emu call [--conv {cdecl,stdcall,thiscall,fastcall}] [--limit N] ADDR [ARG...]   # call ADDR with integer args on the Image backend; prints the return value
```

### typed

```
rk typed merge-fields [--fields FIELDS] --out OUT   # merge raw TSVs and manual.tsv into fields.tsv, conflicts.txt, verified.txt
rk typed vtables [--out OUT] [--show]       # this-type signatures of the methods in known vtables
rk typed infer --fields FIELDS --decomp DECOMP [--manual MANUAL] --out OUT   # guess the struct of this/param_N from offsets
rk typed prop --fields FIELDS --sigs SIGS --typed TYPED --out OUT   # struct types carried through calls
rk typed unknown --typed TYPED --raw RAW [--wave WAVE] --out OUT   # rank unnamed fields in the typed view
rk typed fnwave --typed TYPED --raw RAW --n N [--target TARGET] --out OUT   # scout task lines for the typed functions with most unnamed fields
rk typed sigs --fields FIELDS --vtable VTABLE --sigraw SIGRAW --prop PROP --decomp DECOMP --out OUT   # combine signature sources into sigs.tsv
rk typed match --root ROOT --out OUT [--min-types N] [--pairs]   # name unit fields by matching their values against the DB tables
```

### rtti

```
rk rtti classes [--grep GREP]               # class keys with their vtable VAs
rk rtti vtable NAME                         # vtable VA, slot and function VA for each vtable of a class
rk rtti owner ADDR                          # class, vtable VA and slot for each vtable slot holding a function
```

On EU5 the class keys end in an `@unity_...` suffix, so `rtti vtable` needs the full name. Find it with `rk -t eu5-1.4.9 rtti classes | grep NAME`.

### match

```
rk match ADDR --from SRC --to DST [--top N] # cross-build matcher: best candidates for ADDR in build DST
```

### nav

```
rk nav known ARGS                           # lines already written about addresses or words
rk nav card ADDR...                         # one card per function
rk nav show [--full] [--raw] [--part N] ADDR   # decompiled C with callees labelled
rk nav search REGEX                         # regex over labels, names and decompiled C
rk nav tree ADDR [--depth N]                # call tree below a function
rk nav callers ADDR                         # who calls a function (labelled)
rk nav refs ADDR                            # every mention of a function in the notes
rk nav unread ADDR [--depth N] [--all]      # unread functions in a call tree
rk nav label ADDR TEXT                      # add or replace a curated label (writes)
rk nav wave-known TASKS OUT                 # scout wave guard; exit code 3 when there are hits
rk nav decomp ADDR...                       # decompile the missing functions in one Ghidra batch
```

`nav callers` on x64 lists every function with a direct E8 call or E9 jump (tail call) to ADDR, from one sweep of
the exe cached per md5. It does not mark which kind a caller has, and it does not list address-taken references
(a `lea` of the entry, a vtable or table slot); use `scan ptrs` or `scan refs` for those. `scan refs` is a raw
byte match on RIP-relative fields with no instruction-boundary check, so it also reports false hits inside other
instructions. `nav callers` does not report those.

### retwidth

```
rk retwidth ADDR...                         # u8, u32 or ? verdict for the return width of each function
```

### judge

```
rk judge split [--cases CASES] CAPTURE...   # split capture rows into cases/<addr>.jsonl and index.json
rk judge run [--all] [--kernels KERNELS] [--cases CASES] [--recorded] [--json JSON] [--perturb N] [--seed SEED] [ADDR]   # judge kernels against their saved cases
rk judge fn ADDR KERNEL.py [--cases N] [--seed S] [--rows FILE...] [--limit N] [--json OUT] [--mutants [MAX]]   # judge a kernel against the real function on generated cases
```

`judge fn` (rekit/judge/fn.py) judges any function, not only registry lambdas. The kernel file declares the inputs
(`ARGS` for rcx, rdx, r8, r9 then the stack; `DEFINES` for image globals with ranges; `VALUES` for per-case tables;
`STUBS` for callees the case supplies) and the outputs (`OUT`: `Ret(bits)`, `Mem(at, size, nowrite=True)`), then
`run(x, a)` returns one value per output, `None` for "the function wrote nothing there". Case i is built from
`Random(f"{seed}:{i}")` on the exe image. Verdicts: PASS, WEAK (fewer than `MIN_DISTINCT` distinct outputs, or
thin evidence: fewer than 30 valid cases or under 25% of those requested, `MIN_VALID` and `MIN_SHARE` in fn.py; the
line prints `valid n/requested (floor 30, 25%)`), missing_input, FAIL. A generated case the real call cannot finish (no return within `--limit`, a read outside the case
memory, a jump into generated data) is counted as `invalid` with its reason, not judged. `--rows` runs the same kernel
on snapshot rows (mode "fn": rcx..r9, rsp, stk, base, teb, pages). `--mutants` also judges one-edit mutants of the
kernel's def bodies and lists the survivors. Examples: tests/golden/judge_fn (pow, the stability stepper, allowed
maintenance, two inherent lambdas, 14820ea20).

`judge run --perturb N` (rekit/judge/perturb.py) adds 2N varied copies of every saved case, so a WEAK verdict (a CURVE
slot the same in every capture) can move. The real run of each case is traced for the scalar values it reads on
saved pages (game memory and writable image sections such as the defines; not pointers, code or constants). A value
is a pointer when it points into the saved pages or the image, or when the run reads within 1 MB above it (it
dereferences it); pointers are never varied. N "read" cases rewrite one to three of the read values with the same
variation routine `judge fn` uses (`fn.vary`). N "page" cases rewrite one to three of the other nonzero qwords on the
pages the run read, in the NEAR band only: the real output stays the same, so they catch a kernel that reads a field
the code does not. A case whose real run
cannot finish is dropped by the same rule (no_return, bad_pointer, ran_data, plus no_curve and cpu_fault). Bands: NEAR
(every varied value within 4x of the saved one or of 1.0, same sign, or zero) and EXTREME (huge values, I64 limits).
Verdict with perturbation: FAIL when a NEAR case fails (a wrong formula), FAIL_RANGE when only EXTREME cases fail (a
missing saturation branch), else PASS, WEAK (a PASS on thin varied evidence is WEAK; evidence counts the kept "read"
cases) or CONST. CONST: the real code gave one output on every saved and varied case, with enough kept "read" cases
(not thin), and the kernel returns it each time. CONST shows the function ignores every scalar the perturbation can
reach (the values it read, within the drop rules); it does not prove the function constant: values behind pointers,
callee results that read no varied memory, and branches no case took stay untested, and a kernel that returns the
right literal for the wrong reason passes. Check a CONST kernel's literals against the code. The line shows before and
after verdicts, near and all pass counts, distinct outputs before and after, kept cases per band, drops by reason and
the first failing varied case (band, writes, want, got); `--json` also has a guess at the missing operation. The last
line is the movement table (`WEAK -> PASS: n; ...`). Without the flag `judge run` is unchanged.

### rec

```
rk rec read SPEC BIN OUT                    # decode a recording into OUT/<fn>.jsonl cases and <fn>.regions
rk rec spec [--cap CAP] [--callee-cap CALLEE_CAP] [--callees] [--no-blocks] ADDR...   # recorder spec from the Ghidra decompiles
```

### replay

```
rk replay [--split {dev,held,all}] [--show SHOW] [--json] ADDR DIR...   # replay recorded NTW calls through a translated kernel and judge it
```

### frida

```
rk frida run [--out OUT] [--rows] [SCRIPT]  # attach to the process of -t TARGET, load SCRIPT, print the control folder
rk frida status [--ctl CTL]                 # runner status (latest run of -t TARGET, or the --ctl folder)
rk frida unload [--ctl CTL] [--id ID]       # unload one script (--id) or all of them
rk frida stop [--ctl CTL]                   # unload everything, detach and end the runner
```

### waves

```
rk waves run --agent AGENT --brief BRIEF [--jobs JOBS] [--timeout TIMEOUT] [--pass-dir PASS_DIR] [--dry] ADDRFILE   # run ADDRFILE (one task per line) as a wave
```

Use `--dry` to print the commands without running them.

### seen

```
rk seen ADDR REC [PATH...]                  # values each recorded input path took across a function's cases
```

### sentinel

```
rk sentinel FN REC                          # blocks that no recorded case of a function ran
```

### eu5

```
rk eu5 card ADDR...                         # EU5 card: lambda card (case file) or scorer card (no case file: size, callers, vtable, breakdown strings, defines, ai_debug gate, parts)
rk eu5 defines [GREP]                       # define values as 'VA<TAB>NS.NAME', names containing GREP
rk eu5 modifier KEY                         # modifier id global by address (0x...) or by name substring
rk eu5 define-value NS NAME                 # where a define's value lives: globals with refs and functions, vtable slots
rk eu5 hidden-defines                       # defines the engine registers that no vanilla defines file declares
rk eu5 scorers [--grep WORD] [--tasks FILE] # functions that read ai_debug: size, mark, label, breakdown strings; --tasks writes the non-K rows as wave tasks
```

### stats

```
rk stats covreport [--from HH:MM:SS] [--to HH:MM:SS] COV LAB   # which functions ran in a lab's span, and which notes never mention
rk stats haiku [--since-run SINCE_RUN]      # Haiku translation success rates from kloop logs
rk stats covphase [--start START] [--order ORDER] [--end END] COV   # coverage by phase for one lab
rk stats covtargets RUNS [N]                # unread functions that ran in the cov battles, ranked by known callers
```

### bench

```
rk bench gen DIR                            # write benchmark harness scripts and meta.json
rk bench report --raw RAW DIR PROF_CSV      # run time vs describe vs profiler, ms per game month
rk bench prof CSV                           # profiler ms per month per system
rk bench fstrings ADDR...                   # strings referenced by the function containing each address
```

### spec-repair

```
rk spec-repair ADDR DIR...                  # add recorder spec lines for the judge's missing reads and writes
```

### mutate

```
rk mutate [--max MAX] ADDR DIR...           # do the recorded cases catch one-edit bugs in a kernel
```

### ntw

```
rk ntw kvmap START END                      # name to slot offset pairs in a kv block builder
rk ntw kvannot [--c-dir C_DIR] MAPS FUNC... # decompiled C with getter calls replaced by KV(name)
rk ntw kvrefs MAP [MIN]                     # functions ranked by distinct kv constants touched
rk ntw kvtypes MAP FUNC...                  # morale entry types and the kv constant read before each
rk ntw kvchain MAP DISP...                  # kv slot reads through a block pointer loaded from [X + DISP]
rk ntw anim [--grep GREP] [ID...]           # animation names for ids, or ids whose name contains GREP
```

### kloop

```
rk kloop [OPTIONS]                          # hands-off kernel loop: record, translate, judge, repair the spec, accept
```

### kfeed

```
rk kfeed [OPTIONS]                          # grow the kernel queue from queued functions' callees or the chaos survey
```

Run `rk kloop -h` or `rk kfeed -h` for the options.

### typed-build

```
rk typed-build build --out OUT [--fields FIELDS] [--decomp DECOMP] [--addrs ADDRS]   # merge fields, vtables, sigs, then typed decompile into OUT/out_typed
rk typed-build loop --out OUT [--fields FIELDS] [--decomp DECOMP] [--rounds ROUNDS] [--name NAME]   # rounds of type prop (+ fieldfn naming wave) and rebuild
```

### scout

```
rk scout save [--out OUT] TAG               # reply lines on stdin: append to scouts_wide.md and label (--out: lines only)
rk scout labels FILE...                     # label reply files (a deep/ file: first line only, tag deep)
```

## Known guard hook

`rekit/known_hook.py` is a PreToolUse hook. When a tool call names a function address of a target, it adds what is already written about that address to the context, once per address per session. It never blocks. Run it from the Deep Research root:

```
python -m rekit.known_hook                  # reads the hook JSON on stdin; use the rekit venv python
```

## Common flows

Find who uses a string:

```
rk -t eu5-1.4.9 pe find "TEXT"              # addresses of the C string
rk -t eu5-1.4.9 scan refs "TEXT"            # code that references the string
rk -t eu5-1.4.9 nav callers ADDR            # who calls a function found above
```

Decompile a function:

```
rk -t eu5-1.4.9 ghidra decompile ADDR       # write OUT/f_<entry>.c (one Ghidra session)
rk -t eu5-1.4.9 nav show ADDR               # decompiled C with callees labelled
rk -t eu5-1.4.9 annotate body PATH          # card view of one decompiled file
```

NTW card:

```
rk -t ntw-1.3.0 nav card ADDR               # one card per function
```

EU5 card:

```
rk -t eu5-1.4.9 eu5 card ADDR               # lambda card: kind, captured p values, labelled callees, decompile body
```

Cross-build match (find the 1.4.9 version of a 1.4.0 function):

```
rk match ADDR --from eu5-1.4.0 --to eu5-1.4.9   # best candidates in the 1.4.9 build
```

Judge a kernel:

```
rk judge run ADDR                           # judge one kernel against its saved cases
rk judge run --all                          # judge every case file
```

## MCP server

`mcp/server.py` runs the rekit tools as an MCP server over stdio. Start it with the rekit venv:

```
~/.local/share/rekit/venv/bin/python mcp/server.py
```

Register this command as a stdio server in your MCP client. Every tool except `targets` takes the target name first. Use `targets` to list the names. Errors come back as text that starts with `error:`.

Tools, grouped (59 in total):

- Targets: `targets`
- PE and bytes: `pe_info`, `func_of`, `cstr`, `find`, `ptrs_to`, `read`
- Disassembly: `dis_around`, `dis_span`, `dis_before`
- Ghidra and references: `decompile` (CLI: `rk ghidra decompile`, which writes the files instead of returning the text), `xrefs`, `refs`, `callers`, `ptrs`, `ops`, `offset`, `entfield`, `luareg`, `anyrefs`, `scan_grep`, `ghidra_tree`
- Navigator, annotation and symbols: `nav_known`, `nav_card`, `nav_show`, `nav_search`, `nav_tree`, `nav_callers`, `nav_refs`, `nav_unread`, `nav_label`, `annotate_body`, `annotate_files`, `symbol_get`, `symbol_list`
- Matching, judging and replay: `match`, `judge_run`, `judge_split`, `width`, `replay`, `rec_spec`, `emu_call`
- RTTI: `rtti_classes`, `rtti_vtable`, `rtti_owners`
- Seen, sentinels and stats: `seen`, `sentinel_hits`, `haiku_stats`, `fstrings` (CLI: `rk bench fstrings ADDR...`)
- NTW: `ntw_anim`, `ntw_kvmap`, `ntw_kvrefs`
- EU5: `eu5_define`, `eu5_modifier_global`, `eu5_card`, `eu5_defines`, `eu5_modifier`, `eu5_define_value`, `eu5_hidden_defines`

## Safety

- **Ghidra memory.** Each Ghidra session gets a heap set by `RK_GHIDRA_MAXMEM`. The variable overrides the target's `maxmem`. Without either, the default is 8G. The tests use 8G too, so a running game keeps its memory. Each call starts one JVM, so batch addresses.
- **Frida.** `rk frida run` attaches to a live game process. It uses the process of the target named by `-t` (or `$RK_TARGET`). Pass `-t` on every Frida command so the target is explicit. Run it only when you mean to attach.
- **Writes.** `rk target-add`, `rk nav label`, `rk nav decomp`, `rk ghidra decompile` and `rk annotate files` write files. `rk ghidra typed` does not save anything. `rk waves run --dry` only prints.
- **Tests.** `RK_SKIP_GHIDRA=1` skips tests that start Ghidra. `RK_SKIP_FRIDA=1` skips the Frida test. Under load the full `tests/run.py` takes over 30 minutes; run a filtered set with `RK_SKIP_GHIDRA=1 python tests/run.py <name filter>`.
