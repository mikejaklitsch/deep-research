# Decoding with agents

Built on NTW (`~/ntw-ai-bridge`). The lead picks the questions and builds the checks; haiku scouts do volume reads.

## Navigator

`rk -t ntw-1.3.0 nav` (also in the rekit MCP server as the `nav_*` tools):
- `known ADDR|WORDS`: every line already written about a function. Run it before any new read.
- `card ADDR`: size, label, callers, labelled callees, coverage windows, notes, constants, fields, globals.
- `show ADDR [--full|--part N]`, `tree`, `callers`, `refs`, `search`, `unread`, `decomp`, `label ADDR TEXT`.
- Labels in `~/ntw-ai-bridge/re/labels.tsv`: `?` unverified scout read, `~` snippet from notes.
- Marks: K known, S scout read, D decompiled unread, U untouched, L library.

## Scout waves

- Briefs in `~/ntw-ai-bridge/re/briefs/` (`small.md` rough read, `deep.md` one rule, `part.md` + `merge.md` for long
  functions). A launch prompt is one line: "Follow ~/ntw-ai-bridge/re/briefs/part.md. Task: 6392c0 2".
- `rk -t ntw-1.3.0 waves run --agent haiku-scout --brief BRIEF [--jobs N] TASKFILE` in a background Bash call: one
  notification per wave. Its known guard skips a task whose addresses already have notes; read them first
  (`rk nav wave-known TASKS OUT` lists the hits, exit code 3).
- Scouts write files and reply one line. `rk -t ntw-1.3.0 scout save TAG` (reply lines on stdin) and
  `rk -t ntw-1.3.0 scout labels FILE...` save the replies as `?` labels. A scout read is not decoded until checked against quoted lines or a log.

## Machine checks

- Kernel loop (`rk kloop`): record calls of a function in a game lab (`hooks_rec.c`), have a scout translate it,
  replay the recordings, accept or repair. Partial = some blocks never ran. Judge only by replay, never by the scout.
- Typed view: struct and field facts merged from many sources with confidence (`re/fields/README.md`).

## EU5 kernel loop

rekit has the EU5 port (`live-replay-judge.md`): `rk -t eu5-1.4.9 eu5 card` cards, `briefs/lambda.md`, the
`haiku-translator` agent (`agents/`) and `rk -t eu5-1.4.9 waves run --agent haiku-translator --brief briefs/lambda.md
ADDRFILE`. The judge runs the real function on snapshots of game memory, so callees run
for real and need no recording. It flags `missing_input` and `WEAK` passes.
