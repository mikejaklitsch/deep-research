"""Grow kernels/queue.tsv outward from what is already queued: a function's callees run when it runs, so they
inherit its lab. Picks game functions (not library), not yet queued, of a size a scout can translate.
Usage: python3 tools/kfeed.py [--max 100] [--depth 3] [--min-size 8] [--max-size 1500] [--dry]
Run it again later to take the next ring (the newly queued functions' callees).
--chaos: queue from the coverage survey instead (re/coverage/chaos_reach.tsv, tools/chaos_survey.py): functions seen
running in a chaos battle (known ones first, unread ones only under a known caller), smallest first, each with lab chaos<SEED> (the seed where it ran in most windows). A queued
function stuck as "never reached" gets the best seed not yet tried for it and is reset to new."""
import argparse, re, subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
Q = ROOT / "kernels/queue.tsv"
NAV = str(Path.home() / "tools/ntw-nav")
LINE = re.compile(r"^\s*([0-9a-f]{8})\s+([KSDUL])\s+(\d+)")


def queued():
    out = {}
    for l in open(Q):
        f = l.split()
        if f and not l.startswith("#"):
            out[f[0].lower().lstrip("0")] = f[1] if len(f) > 1 else ""
    return out


def chaos(a, q):
    import sys
    sys.path.insert(0, str(ROOT / "tools"))
    from ntw_nav import Index
    ix = Index()
    reach = {}
    for l in open(ROOT / "re/coverage/chaos_reach.tsv"):
        f = l.split()
        reach.setdefault(f[0], {})[f[1]] = reach.get(f[0], {}).get(f[1], 0) + int(f[2])
    st = {}
    stp = ROOT / "kernels/status.tsv"
    for l in open(stp):
        p = l.rstrip("\n").split("\t")
        if len(p) >= 4 and not l.startswith("#"):
            st[p[0]] = p
    new, moved = [], {}
    for c, seeds in reach.items():
        n = int(c, 16)
        if ix.mark(n) == "L" or n >= 0x1000000 or not a.min_size <= ix.size.get(n, 0) <= a.max_size:
            continue
        tried = set(re.findall(r"lab (\S+) never reached", st[c][4] if c in st and len(st[c]) > 4 else ""))
        left = sorted((s for s in seeds if f"chaos{s}" not in tried), key=lambda s: -seeds[s])
        if not left:
            continue
        # battle code first: K (in our notes) and S (scout read); unread ones only when a K/S function calls them
        # (the rest of what runs in a battle is mostly render, UI and sound: not worth Haiku tokens)
        rank = {"K": 0, "S": 1}.get(ix.mark(n), 2)
        if rank == 2 and not any(ix.mark(x) in ("K", "S") for x in ix.callers.get(n, [])):
            # a known function 2-6 calls up also counts, after the direct ones (304 of 1526 unread, 2026-11-06)
            seen_up, front = {n}, [n]
            for _ in range(6):
                front = [y for f in front for y in ix.callers.get(f, []) if y not in seen_up]
                seen_up.update(front)
            rank = 3
            if not any(ix.mark(y) in ("K", "S") for y in seen_up - {n}):
                # or it calls a known function that is not a widely shared helper (at most 100 callers: string assign
                # has 664, so calling it says nothing about battle code). +434, 2026-11-06
                if not any(ix.mark(y) in ("K", "S") and y < 0x1000000 and len(ix.callers.get(y, [])) <= 100
                           for y in ix.calls.get(n, [])):
                    continue
                rank = 4
        if c not in q:
            new.append((rank, ix.size.get(n, 0), c, f"chaos{left[0]}"))
        elif c in st and st[c][1] == "stuck" and "never reached" in st[c][4]:
            moved[c] = f"chaos{left[0]}"
    new.sort()
    picked = [(c, lab) for _, _, c, lab in new[:a.max]]
    for c, lab in picked:
        print(c, lab)
    print(f"{len(picked)} of {len(new)} new, {len(moved)} never-reached moved to another seed", "(dry run)" if a.dry else "added")
    if a.dry:
        return
    if moved:
        lines = [l if not l.split() or l.split()[0].lower().lstrip("0") not in moved
                 else f"{l.split()[0]} {moved[l.split()[0].lower().lstrip('0')]}\n" for l in open(Q)]
        Q.write_text("".join(lines))
        rows = [l if l.split("\t")[0] not in moved else "\t".join([l.split("\t")[0], "new", "", "0", l.rstrip("\n").split("\t")[4]]) + "\n"
                for l in open(stp)]
        stp.write_text("".join(rows))
    with open(Q, "a") as f:
        f.writelines(f"{c} {lab}\n" for c, lab in picked)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--max", type=int, default=100)
    ap.add_argument("--depth", type=int, default=3)
    ap.add_argument("--min-size", type=int, default=8)
    ap.add_argument("--max-size", type=int, default=1500)
    ap.add_argument("--dry", action="store_true")
    ap.add_argument("--chaos", action="store_true", help="queue from the chaos coverage survey")
    a = ap.parse_args()
    q = queued()
    if a.chaos:
        return chaos(a, q)
    new = {}
    for addr, lab in q.items():
        if not lab:
            continue
        tree = subprocess.run([NAV, "tree", addr, "--depth", str(a.depth)], capture_output=True, text=True).stdout
        for l in tree.splitlines()[1:]:
            m = LINE.match(l)
            if not m:
                continue
            c, mark, size = m.group(1).lstrip("0"), m.group(2), int(m.group(3))
            # 0x1000000 and up is engine runtime (allocator 10d3140, init guards 126df40): kernels call it, not translate it
            if mark == "L" or int(c, 16) >= 0x1000000 or c in q or c in new or not a.min_size <= size <= a.max_size:
                continue
            new[c] = lab
    picked = list(new.items())[:a.max]
    for c, lab in picked:
        print(c, lab)
    print(f"{len(picked)} of {len(new)} candidates", "(dry run)" if a.dry else "added")
    if not a.dry and picked:
        with open(Q, "a") as f:
            f.writelines(f"{c} {lab}\n" for c, lab in picked)


if __name__ == "__main__":
    main()
