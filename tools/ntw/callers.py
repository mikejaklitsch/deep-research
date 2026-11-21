"""callers.py exe addr... : find E8 rel32 calls, E9 jumps and absolute pointers to each address."""
import sys, struct, pefile
pe = pefile.PE(sys.argv[1], fast_load=True)
img = pe.get_memory_mapped_image(); base = pe.OPTIONAL_HEADER.ImageBase
targets = {int(a, 16): [] for a in sys.argv[2:]}
for off in range(0x1000, len(img) - 5):
    op = img[off]
    if op in (0xE8, 0xE9):
        dest = (base + off + 5 + struct.unpack_from('<i', img, off + 1)[0]) & 0xffffffff
        if dest in targets: targets[dest].append(('call ' if op == 0xE8 else 'jmp ') + hex(base + off))
for t, h in targets.items():
    ptr = struct.pack('<I', t); j = img.find(ptr); ptrs = []
    while j != -1 and len(ptrs) < 10: ptrs.append(hex(base + j)); j = img.find(ptr, j + 1)
    print(hex(t), h[:12], 'ptrs', ptrs)
