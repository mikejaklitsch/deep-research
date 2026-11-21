"""Memory backends for the emulator. A backend serves pages of one process image at their runtime addresses.

Interface (all an Emulator uses; T9b adds Live with the same four members):
    pe              rekit.pe.PE of the module whose preferred-base VAs callers use (bits, base, size_of_image)
    base            runtime base of that module (pe.base for Image; the game's load address for Frozen and Live)
    read_page(pg)   the 4 KiB page at runtime address pg as bytes, or None when the backend cannot serve it
    teb(tid=None)   the TEB address to put in GS (x64) or FS (x86); 0 when there is none
Optional: chunk, the mapping granularity in bytes (default one page; a Live backend may use 64 KiB).
"""
import base64
import zlib

PAGE = 0x1000


class Image:
    """The PE file as loaded at its preferred base: headers, then each section's raw data (bss reads as zeros)."""

    def __init__(self, pe):
        self.pe = pe
        self.base = pe.base

    def read_page(self, pg):
        pe = self.pe
        r = pg - pe.base
        if r < 0 or r >= pe.size_of_image:
            return None
        out = bytearray(PAGE)
        if r < PAGE:
            out[:] = pe.data[:PAGE].ljust(PAGE, b"\0")
        for s in pe.sections:
            lo, hi = max(r, s.rva), min(r + PAGE, s.rva + s.raw_size)
            if lo < hi:
                out[lo - r:hi - r] = pe.bytes_of(s)[lo - s.rva:hi - s.rva]
        return bytes(out)

    def teb(self, tid=None):
        return 0


def decode_pages(pp):
    """Case-file pages {"hexaddr": base64(zlib(page))} -> {addr: bytes}."""
    return {int(a, 16): zlib.decompress(base64.b64decode(d)) for a, d in pp.items()}


def encode_pages(pages):
    """{addr: bytes} -> the case-file form (inverse of decode_pages)."""
    return {f"{a:x}": base64.b64encode(zlib.compress(d, 6)).decode() for a, d in pages.items()}


class Frozen:
    """Only the pages a snapshot saved, at the runtime addresses the game had. Any other read is missing input."""

    def __init__(self, pe, pages, base, teb=0):
        self.pe, self.pages, self.base, self._teb = pe, pages, base, teb

    @classmethod
    def from_case(cls, pe, row):
        """A snapshot case row (keys pages, base, teb)."""
        return cls(pe, decode_pages(row["pages"]), int(row["base"], 0), int(row.get("teb", "0"), 0))

    def read_page(self, pg):
        return self.pages.get(pg)

    def teb(self, tid=None):
        return self._teb
