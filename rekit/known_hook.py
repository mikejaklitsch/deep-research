"""PreToolUse hook (any tool, never blocks): when a tool call names a function address of a target, put what is already
written about it (rekit.nav known_block) into the context, once per address per session. Made target-generic from
ntw_known_hook.py (T7c); the NTW behaviour is kept.

Addresses come from nav.addrs_in on each target's Index, so a target only claims addresses inside its own range.
FUN_ names count anywhere. NTW: 0x-prefixed or bare 6-7 hex only when the input also names the NTW tools, the bridge or
the Research / lab paths. Other games (EU5): FUN_ names and 0x-prefixed addresses. NTW is skipped under an EU5 folder.
Targets are listed newest first, so when two builds of one game claim the same address the newer build wins.
Shown addresses are kept in /dev/shm/ntw-known/<session_id>. Prints nothing and exits 0 when there is nothing to add.
Hook command (settings.json PreToolUse): PYTHONPATH=<Deep Research> <rekit venv python> -m rekit.known_hook.
Speed: it runs on every tool call, so nav and numpy load only when the input may name an address, and a target's
function index is built only when the text names an address inside that target's range (read from the PE header).
"""
import json
import os
import re
import sys
from types import SimpleNamespace

PRE = re.compile(r"(?i)FUN_[0-9a-f]{8,9}|0x[0-9a-f]{9}\b")
BARE = re.compile(r"(?i)\b(0x)?[0-9a-f]{6,7}\b")
CTX = re.compile(r"ntw[-_]nav|ntw-ai-bridge|NTW Research|ntw-labs|ghidra_ntw|scout_wave|ntw_known|ntw_\w+\(|fastsim|"
                 r"/re/briefs|\brk[ -]nav\b")
CMD = re.compile(r"ntw[-_]nav(\.py)?\W+(card|show|known)\b|ntw_(card|show|known)\b|"
                 r"\brk\b.{0,40}?\bnav\W+(card|show|known)\b")
SHM = "/dev/shm/ntw-known"


def _maybe(raw):
    return bool(PRE.search(raw) or (CTX.search(raw) and BARE.search(raw)))


def _targets_for(cwd, targets):
    if "Europa Universalis" in (cwd or ""):
        return [t for t in targets if t.game != "ntw"]
    return list(targets)


def _range(t):
    """Cheap stand-in for nav.Index in nav.addrs_in (lo, hi, hexw): [data] addr_range, else the PE header ImageBase
    plus module_size. None when the exe cannot be read."""
    lo, hi = t.data.get("addr_range", [0, 0]) or [0, 0]
    if not hi:
        from .pe import image_base
        try:
            base = image_base(t.exe)
        except (OSError, ValueError):
            return None
        lo, hi = base + 0x1000, base + t.module_size
    return SimpleNamespace(lo=lo, hi=hi, hexw=len(f"{hi - 1:x}"))


def found(text, targets):
    """[(index, function entry, address)] for each address the text names, claimed by the first target that has it."""
    from . import nav
    ctx = bool(CTX.search(text))
    out, claimed = [], set()
    for t in targets:
        r = _range(t)
        if r is not None and set(nav.addrs_in(r, text, bare=ctx if t.game == "ntw" else False)) <= claimed:
            continue                            # names nothing in this target, or a newer build already claimed it
        ix = nav.Index(t)
        for a in nav.addrs_in(ix, text, bare=ctx if t.game == "ntw" else False):
            if a not in claimed:
                claimed.add(a)
                out.append((ix, ix.func(a), a))
    return out


def context(text, targets, seen=None):
    """The additionalContext for the addresses in text not yet in seen (a set of hex strings, updated in place).
    "" when there is nothing to add. Pass seen=None for no session memory."""
    seen = set() if seen is None else seen
    todo = []
    for ix, f, a in found(text, targets):
        if f"{f:x}" not in seen:
            todo.append((ix, f))
        seen.update({f"{f:x}", f"{a:x}"})
    if not todo or CMD.search(text):           # card / show / known print the block themselves
        return ""
    from . import nav
    blocks = [b for b in (nav.known_block(ix, f, limit=12) for ix, f in todo) if " 0 line(s)" not in b]
    if not blocks:
        return ""
    return "ntw-known (already written; quote it, decode only what is missing):\n" + "\n\n".join(blocks)


def main():
    raw = sys.stdin.read()
    try:
        if not _maybe(raw):
            sys.exit(0)
        data = json.loads(raw)
        from . import target as T
        targets = _targets_for(data.get("cwd"), sorted(T.all_targets(), key=lambda t: t.name, reverse=True))
        text = json.dumps(data.get("tool_input") or {}).replace("\\\\", "\\")
        sid = data.get("session_id") or ""
        if not re.fullmatch(r"[\w-]{1,128}", sid):
            sid = "nosession"
        spath = os.path.join(SHM, sid)
        before = set(open(spath).read().split()) if os.path.exists(spath) else set()
        seen = set(before)
        ctx = context(text, targets, seen) if targets else ""
        if seen != before:
            os.makedirs(SHM, exist_ok=True)
            with open(spath, "w") as w:
                w.write("\n".join(sorted(seen)) + "\n")
        if ctx:
            print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": ctx}}))
    except SystemExit:
        raise
    except Exception:
        pass
    sys.exit(0)


if __name__ == "__main__":
    main()
