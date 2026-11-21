"""ctxdis.py exe addr... [-n N]: disassemble the N (default 6) instructions before and including each address."""
import sys, pefile, capstone
args = sys.argv[2:]; n = 6
if "-n" in args:
    i = args.index("-n"); n = int(args[i + 1]); del args[i:i + 2]
pe = pefile.PE(sys.argv[1], fast_load=True); img = pe.get_memory_mapped_image(); base = pe.OPTIONAL_HEADER.ImageBase
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
for a in args:
    a = int(a, 16)
    for back in range(40, 120):   # find a start that decodes cleanly onto the address
        ins = list(md.disasm(img[a - base - back:a - base + 8], a - back))
        if any(x.address == a for x in ins):
            k = [x.address for x in ins].index(a)
            print(f"-- {a:08x}")
            for x in ins[max(0, k - n + 1):k + 1]:
                print(f"   {x.address:08x}  {x.mnemonic:6} {x.op_str}")
            break
