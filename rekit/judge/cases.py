"""Case files: capture rows split into one `<addr>.jsonl` per function plus `index.json`.

A capture row is one probe hit after the snapshot handler ran (keys fn, mode, tid, registers, stk, base, teb, pages,
and the truth: kind, p from the probe; kind_in, p_in, p_built or value from the handler). A capture file holds
JSON lines, each either {"rows": [...]} or one row. Case file lines are {"rows": [row]}.
index.json: {addr: [[kind, p], ...]} in file order, the captured curves without the pages.
"""
import json
from pathlib import Path

from .eu5 import site


def read_rows(path):
    """Every row of a capture or case file."""
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        o = json.loads(line)
        yield from (o["rows"] if isinstance(o, dict) and "rows" in o else [o])


def case_files(cases_dir, addr=None):
    d = Path(cases_dir)
    if addr:
        f = d / f"{addr}.jsonl"
        return [f] if f.exists() else []
    return sorted(d.glob("*.jsonl"))


def split(captures, out_dir):
    """Write the rows of the capture files into out_dir/<addr>.jsonl and out_dir/index.json (replacing the files
    of the addresses it writes; other case files stay). Rows with an "error" (the handler failed) are skipped.
    Returns {addr: number of rows}."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    by = {}
    for c in captures:
        for r in read_rows(c):
            if "error" in r:
                continue
            by.setdefault(site(r).addr(r), []).append(r)
    idx_path = out / "index.json"
    index = json.loads(idx_path.read_text(encoding="utf-8")) if idx_path.exists() else {}
    for addr, rows in by.items():
        with open(out / f"{addr}.jsonl", "w", encoding="utf-8") as f:
            for r in rows:
                f.write(json.dumps({"rows": [r]}) + "\n")
        index[addr] = [[r.get("kind"), r.get("p")] for r in rows]
    idx_path.write_text(json.dumps(index), encoding="utf-8")
    return {a: len(rs) for a, rs in by.items()}
