# Decoding with agents

Built on NTW (`~/ntw-ai-bridge`). The lead picks the questions and builds the checks; haiku scouts do volume reads.

## Navigator

`~/tools/ntw-nav` (also an MCP server, `ntw-nav`):
- `known ADDR|WORDS`: every line already written about a function. Run it before any new read.
- `card ADDR`: size, label, callers, labelled callees, coverage windows, notes, constants, fields, globals.
- `show ADDR [--full|--part N]`, `tree`, `callers`, `refs`, `search`, `unread`, `decomp`, `label ADDR TEXT`.
- Labels in `~/ntw-ai-bridge/re/labels.tsv`: `?` unverified scout read, `~` snippet from notes.
- Marks: K known, S scout read, D decompiled unread, U untouched, L library.

## Scout waves

- Briefs in `~/ntw-ai-bridge/re/briefs/` (`small.md` rough read, `deep.md` one rule, `part.md` + `merge.md` for long
  functions). A launch prompt is one line: "Follow ~/ntw-ai-bridge/re/briefs/part.md. Task: 6392c0 2".
- `tools/scout_wave.sh TASKFILE [JOBS]` in a background Bash call: one notification per wave. It stops when a task's
  addresses already have notes; read them, then rerun with `NTW_KNOWN_ACK=1`.
- Scouts write files and reply one line. A scout read is not decoded until checked against quoted lines or a log.

## Machine checks

- Kernel loop (`tools/kloop.py`): record calls of a function in a game lab (`hooks_rec.c`), have a scout translate it,
  replay the recordings, accept or repair. Partial = some blocks never ran. Judge only by replay, never by the scout.
- Typed view: struct and field facts merged from many sources with confidence (`re/fields/README.md`).

## EU5 kernel loop

`~/tools/eu5re` has the EU5 port (`live-replay-judge.md`): `card.py` cards, `briefs/lambda.md`, the project-local
`haiku-translator` agent and `wave.sh`. The judge runs the real function on snapshots of game memory, so callees run
for real and need no recording. It flags `missing_input` and `WEAK` passes.
