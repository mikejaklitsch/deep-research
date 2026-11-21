"""Waves: run one wave of headless agent tasks in parallel and print one summary (replaces tools/eu5re/wave.sh).

    rk [-t TARGET] waves run ADDRFILE --agent AGENT --brief BRIEF [--jobs N] [--timeout S] [--pass-dir DIR] [--dry]

ADDRFILE holds one task per line (usually one address). The known guard skips a task whose address already has
written notes in the target (nav.known). --pass-dir adds the EU5 rule: skip when DIR/ADDR.md has PASS on its first
line. Each run is `claude -p --agent AGENT --model haiku` with the brief and the task line. --dry prints the commands
(and the skips) without running anything. Output: one line per task, then one count line.
"""
import argparse
import shlex
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import nav
from . import target as T


def default_cmd(agent, brief, task):
    return ["claude", "-p", "--agent", agent, "--model", "haiku", "--permission-mode", "bypassPermissions",
            f"Follow {brief}. Task: {task}"]


def _first(task):
    p = task.split()
    return p[0] if p else ""


def known_guard(t):
    """Guard for target t: a task naming an address with written notes (nav.known) is skipped."""
    ix = nav.Index(t)

    def guard(task):
        tok = _first(task)
        text = tok if tok.upper().startswith("FUN_") else "0x" + tok.removeprefix("0x")
        for a in nav.addrs_in(ix, text):
            n = len(nav.known(ix, a))
            if n:
                return f"{n} line(s) already written about {ix.func(a):x}"
        return None
    return guard


def pass_guard(folder):
    """EU5 rule: a task whose folder/ADDR.md first line has PASS is skipped."""
    d = Path(folder)

    def guard(task):
        try:
            first = (d / f"{_first(task).removeprefix('0x')}.md").read_text(errors="ignore").splitlines()[0]
        except (OSError, IndexError):
            return None
        return "PASS translation" if "PASS" in first else None
    return guard


def combine(*guards):
    def guard(task):
        for g in guards:
            r = g(task) if g else None
            if r:
                return r
        return None
    return guard


def _one(argv, timeout):
    try:
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                           text=True, errors="ignore", timeout=timeout)
    except subprocess.TimeoutExpired:
        return "TIMEOUT"
    except OSError as e:
        return f"NO REPLY (cannot start: {e})"
    lines = [x for x in p.stdout.splitlines() if x.strip()]
    return lines[-1][:160] if lines else "NO REPLY"


def run_wave(tasks, agent, brief, jobs=8, timeout=900, cmd=None, guard=None):
    """Run every task not skipped by guard, jobs at a time; return the summary text. cmd(agent, brief, task) gives
    the argv (default: the real claude command)."""
    cmd = cmd or default_cmd
    status, todo = {}, []
    for i, task in enumerate(tasks):
        why = guard(task) if guard else None
        if why:
            status[i] = f"SKIP {why}"
        else:
            todo.append(i)
    with ThreadPoolExecutor(max_workers=max(1, jobs)) as ex:
        futs = {i: ex.submit(_one, cmd(agent, brief, tasks[i]), timeout) for i in todo}
        for i, f in futs.items():
            status[i] = f.result()
    skip = sum(s.startswith("SKIP ") for s in status.values())
    touts = sum(s == "TIMEOUT" for s in status.values())
    noreply = sum(s.startswith("NO REPLY") for s in status.values())
    lines = [f"{t} {status[i]}" for i, t in enumerate(tasks)]
    lines.append(f"wave: {len(tasks)} tasks, {len(tasks) - skip - touts - noreply} replied, {noreply} no reply, "
                 f"{touts} timeout, {skip} skipped")
    return "\n".join(lines)


def plan(tasks, agent, brief, cmd=None, guard=None):
    """--dry: one line per task, the shell command it would run, or SKIP with the reason."""
    cmd = cmd or default_cmd
    out = []
    for task in tasks:
        why = guard(task) if guard else None
        out.append(f"{task} SKIP {why}" if why else shlex.join(cmd(agent, brief, task)))
    return out


def cmd_run(a):
    tasks = [x.strip() for x in open(a.addrfile) if x.strip()]
    guard = combine(known_guard(T.load(a.target)), pass_guard(a.pass_dir) if a.pass_dir else None)
    if a.dry:
        print("\n".join(plan(tasks, a.agent, a.brief, guard=guard)))
    else:
        print(run_wave(tasks, a.agent, a.brief, jobs=a.jobs, timeout=a.timeout, guard=guard))


def add_cli(sub):
    p = sub.add_parser("waves", help="agent waves: run a wave of headless tasks with the known guard and one summary")
    s = p.add_subparsers(dest="cmd", required=True)
    r = s.add_parser("run", help="run ADDRFILE (one task per line) as a wave")
    r.add_argument("addrfile")
    r.add_argument("--agent", required=True)
    r.add_argument("--brief", required=True)
    r.add_argument("--jobs", type=int, default=8)
    r.add_argument("--timeout", type=int, default=900)
    r.add_argument("--pass-dir", help="EU5 rule: also skip tasks whose DIR/ADDR.md first line has PASS")
    r.add_argument("--dry", action="store_true", help="print the commands, run nothing")
    r.set_defaults(func=cmd_run)
