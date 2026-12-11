"""Local data that a fresh clone does not have: target configs, golden fixtures and game binaries.
A test that needs it calls need() or need_target() first, and run.py counts the test as skipped."""
from pathlib import Path

from rekit import target as T


class MissingLocalData(Exception):
    pass


def need(*paths):
    for p in paths:
        if not Path(p).exists():
            raise MissingLocalData(f"missing {p}")


def need_target(*names):
    for n in names:
        if not (T.targets_dir() / f"{n}.toml").exists():
            raise MissingLocalData(f"unknown target '{n}'")
