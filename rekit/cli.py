"""rk: the command line for every rekit module.

    rk targets
    rk [-t TARGET] <module> <command> [args]

Conventions (all modules): addresses are printed as 0x-prefixed lowercase hex VAs (preferred image base); one result
per line; errors go to stderr with exit code 1. Each module owns its commands through `add_cli(sub)`, which adds one
subparser named after the module and sets `func(args)` on each command. Add a module by listing it in MODULES.
"""
import argparse
import importlib
import sys

from . import target as T

MODULES = ["pe", "disasm", "ghidra", "scan", "symbols", "annotate", "emu", "typed", "rtti", "match", "nav",
           "judge.retwidth", "judge.core", "judge.rec", "judge.replay",
           "frida", "waves",
           "judge.seen", "judge.sentinel", "plugins.eu5", "judge.stats", "bench",
           "judge.spec_repair", "judge.mutate", "plugins.ntw", "judge.kloop", "typed_build", "scout"]


def hexaddr(s):
    """Parse an address argument: 0x1234, 1234 (hex), FUN_00401234, DAT_140001000."""
    s = s.strip()
    for p in ("FUN_", "DAT_", "LAB_", "PTR_", "SUB_"):
        if s.startswith(p):
            s = s[len(p):]
    return int(s, 16)


def fmt(va):
    return f"0x{va:x}"


def cmd_targets(a):
    for t in T.all_targets():
        ok = "exe ok" if t.exe.exists() else "EXE MISSING"
        print(f"{t.name:12s} {t.plugin:4s} {t.ghidra.get('program', ''):16s} {ok}  {t.exe}")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="rk", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-t", "--target", help="target name (default $RK_TARGET)")
    sub = ap.add_subparsers(dest="module", required=True)
    sub.add_parser("targets", help="list targets").set_defaults(func=cmd_targets)
    for m in MODULES:
        try:
            mod = importlib.import_module(f"rekit.{m}")
        except ModuleNotFoundError as e:
            if e.name != f"rekit.{m}":
                raise
            continue                        # module not written yet (task pending)
        if hasattr(mod, "add_cli"):
            mod.add_cli(sub)
    # Pass-through commands (set_defaults(passthrough=True), e.g. rk nav show --full ADDR) parse their own flags:
    # argparse.REMAINDER cannot take a leading option, so unknown leading flags go back in front of their args.
    a, extra = ap.parse_known_args(argv)
    if extra:
        if not getattr(a, "passthrough", False):
            ap.error("unrecognized arguments: " + " ".join(extra))
        a.args = extra + a.args
    try:
        a.func(a)
    except BrokenPipeError:
        pass
    except (ValueError, KeyError, FileNotFoundError, RuntimeError) as e:
        print(f"rk: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
