#!/usr/bin/env python3
"""Compact card for one converter lambda: kind, targets, captured p values, known callees, and the decompile with
local declarations dropped and fixed-point magic constants named. usage: card.py ADDR [ADDR...]"""
import json, os, re, sys

TREE = os.path.expanduser("~/ghidra_proj149/tree")
HERE = os.path.dirname(os.path.abspath(__file__))
CASES = "/mnt/c/Users/Mjaklitsch/AppData/Local/Temp/mnt_cap/cases/index.json"
MAGIC = {
    "0x29f16b11c6d1e109": "/1e5 (magic)", "-0x29f16b11c6d1e109": "/1e5 (magic)", "0xa7c5ac471b48": "/1e5 (magic)",
    "0xc340": "from_1e5 half", "0xb504f333": "mul_1e5 overflow guard", "0x16a09e667": "mul_1e5 overflow guard",
    "0x7fffffffdfffffff": "div_fx reciprocal", "0x40000000": "1.0", "-0x40000000": "-1.0", "0x20000000": "0.5",
    "0x30d4000000000": "from_1e5 range limit", "-0x30d4000000000": "from_1e5 range limit",
    "0x7fffffffffffffff": "I64_MAX", "-0x8000000000000000": "I64_MIN", "0x14fb292c8": "null object",
}
USED = {0: "p0", 1: "p0", 2: "p0 p1 p2 p3", 3: "p0 p1 p2", 4: "p0 p1 p2 p3", 5: "p0 p1 p2 p3 p4"}


def labels():
    d = {}
    p = os.path.join(HERE, "labels.tsv")
    if os.path.exists(p):
        for line in open(p):
            if line.strip() and not line.startswith("#"):
                a, t = line.rstrip("\n").split("\t", 1)
                d[a.lower().removeprefix("0x")] = t
    return d


def cases():
    if not os.path.exists(CASES):
        return {}
    return {a: [(k, [int(v) for v in p]) for k, p in rows] for a, rows in json.load(open(CASES)).items()}


DECL = re.compile(r"^\s*(?:undefined\d*|u?longlong|u?int|u?short|char|byte|bool|float|double|code|ulong|long)\s*\**\s*"
                  r"[A-Za-z_]\w*(?:\s*\[\w+\])?;\s*$")


def body(addr):
    p = os.path.join(TREE, f"f_{addr}.ann.c")
    if not os.path.exists(p):
        return None
    out = []
    lines = open(p).read().splitlines()
    # typed pointers: `name + N` steps N elements, so annotate the byte offset (a common translation error)
    size = {"longlong": 8, "ulonglong": 8, "undefined8": 8, "int": 4, "uint": 4, "undefined4": 4, "float": 4,
            "short": 2, "ushort": 2, "undefined2": 2, "double": 8, "code": 8}
    ptr = {}
    for m in re.finditer(r"\b(\w+) \*(\w+)\b", "\n".join(l for l in lines if DECL.match(l) or "(" in l[:80] and l[:1] != " ")):
        if m.group(1) in size and size[m.group(1)] > 1:
            ptr[m.group(2)] = size[m.group(1)]
    elem = re.compile(r"(?<![\w)*])(" + "|".join(map(re.escape, ptr)) + r") \+ (0x[0-9a-f]+|\d+)\b(?!\s*/\*)") if ptr else None
    for line in lines:
        if not line.strip() or DECL.match(line):
            continue
        line = line.rstrip()
        if elem:
            line = elem.sub(lambda m: f"{m.group(0)}/*= +{int(m.group(2), 0) * ptr[m.group(1)]:#x} bytes*/", line)
        for k, v in MAGIC.items():
            if re.search(r"(?<![\w-])" + re.escape(k) + r"\b", line) and f"/*{v}*/" not in line:
                line = re.sub(r"(?<![\w-])" + re.escape(k) + r"\b", lambda m: m.group(0) + f"/*{v}*/", line, count=1)
        out.append(line)
    return out


def main():
    lab, cs = labels(), cases()
    print("NOTE: Ghidra splits stack arrays. A local declared right after an array can be one of its slots:")
    print("  alStack_170[3] and lStack_158 are the same slot (0x170 - 0x158 = 0x18 = 3 * 8). Writes to it set that p.")
    for a in sys.argv[1:]:
        a = a.lower().removeprefix("0x")
        rows = cs.get(a, [])
        kind = rows[0][0] if rows else "?"
        print(f"LAMBDA {a}  kind {kind}  return {USED.get(kind, '?')} (2^30 fixed point, 1.0 = 0x40000000)")
        for k, p in rows[:4]:
            print("  case p:", " ".join(f"{v / (1 << 30):.6g}" for v in p[:5]))
        b = body(a) or ["(no decompile: run ~/tools/eu5re/decomp.sh 1 1 0x" + a + ")"]
        calls = sorted(set(re.findall(r"FUN_(1[0-9a-f]{8})", "\n".join(b))) - {a})
        for c in calls:
            print(f"  callee {c}: {lab.get(c, 'unlabelled: call it with x.call(0x' + c + ', ...)')}")
        print("\n".join(b))
        print()


if __name__ == "__main__":
    main()
