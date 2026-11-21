#!/bin/bash
# Rebuild the typed view once: vtables, signature merge, typed decompile of every decompiled function plus every typed one.
# Usage: tools/typed_build.sh   (fixes: re/fields/manual.tsv for fields, re/fields/sigs_manual.tsv for signatures)
set -e
cd ~/ntw-ai-bridge
python3 tools/vtables.py >/dev/null
python3 tools/sigs_merge.py | tail -1
[ -f re/fields/sigs_manual.tsv ] && grep -v '^#' re/fields/sigs_manual.tsv >> re/fields/sigs.tsv || true
{ cut -f1 re/fields/sigs.tsv; ls ~/ghidra_ntw/out | sed -n 's/^f_\([0-9a-f]*\)\.c$/\1/p'; } | grep -v '^$' | sort -u > /dev/shm/typed_list.txt
~/tools/ndec-typed --file /dev/shm/typed_list.txt | grep -vE "no function" || true
