"""Targets: one TOML file per binary build in targets/ (or $RK_TARGETS_DIR for tests).

    t = load("eu5-1.4.9");  t.exe, t.ghidra["program"], t.data_path("labels")

Every path a module needs comes from the target file; modules never hard-code paths.
"""
import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def targets_dir():
    return Path(os.environ.get("RK_TARGETS_DIR", ROOT / "targets"))


def resolve(p):
    """'~' expands to home; a relative path is relative to the Deep Research root."""
    p = Path(os.path.expanduser(str(p)))
    return p if p.is_absolute() else ROOT / p


@dataclass
class Target:
    name: str
    game: str
    plugin: str
    exe: Path
    md5: str
    module_size: int
    process: str
    ghidra: dict = field(default_factory=dict)
    data: dict = field(default_factory=dict)
    file: Path = None

    def gpath(self, key):
        """A path from the [ghidra] table, resolved, or None."""
        v = self.ghidra.get(key)
        return resolve(v) if v else None

    def data_path(self, key):
        """A path from the [data] table, resolved, or None."""
        v = self.data.get(key)
        return resolve(v) if v else None

    def notes_dirs(self):
        return [resolve(p) for p in self.data.get("notes", [])]

    def work_dir(self):
        """Gitignored scratch and captures for this target: work/<name>/."""
        d = ROOT / "work" / self.name
        d.mkdir(parents=True, exist_ok=True)
        return d


def load(name=None):
    """Load a target by name; None means $RK_TARGET."""
    name = name or os.environ.get("RK_TARGET")
    if not name:
        raise SystemExit("no target: pass -t NAME or set RK_TARGET (rk targets lists them)")
    f = targets_dir() / f"{name}.toml"
    if not f.exists():
        raise SystemExit(f"unknown target {name!r}; known: {', '.join(names())}")
    d = tomllib.loads(f.read_text(encoding="utf-8"))
    return Target(name=d["name"], game=d.get("game", ""), plugin=d.get("plugin", ""), exe=resolve(d["exe"]),
                  md5=d.get("md5", ""), module_size=d.get("module_size", 0), process=d.get("process", ""),
                  ghidra=d.get("ghidra", {}), data=d.get("data", {}), file=f)


def names():
    return sorted(p.stem for p in targets_dir().glob("*.toml"))


def all_targets():
    return [load(n) for n in names()]
