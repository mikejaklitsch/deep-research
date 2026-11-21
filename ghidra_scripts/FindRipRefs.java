// Find RIP-relative references (disp32 operands) to given addresses in an
// unanalyzed x64 PE, and map each hit to its function through .pdata.
// Args: <0xaddr> [...]
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.mem.*;
import java.util.*;

public class FindRipRefs extends GhidraScript {
    @Override
    public void run() throws Exception {
        Memory mem = currentProgram.getMemory();
        long base = currentProgram.getImageBase().getOffset();
        Map<Long, String> targets = new HashMap<>();
        for (String a : getScriptArgs()) targets.put(Long.decode(a), a);

        // .pdata: RUNTIME_FUNCTION { begin RVA, end RVA, unwind RVA }
        MemoryBlock pdata = mem.getBlock(".pdata");
        int[] begins = new int[0], ends = new int[0];
        if (pdata != null) {
            int n = (int) (pdata.getSize() / 12);
            begins = new int[n]; ends = new int[n];
            byte[] pb = new byte[(int) pdata.getSize()];
            pdata.getBytes(pdata.getStart(), pb);
            java.nio.ByteBuffer bb = java.nio.ByteBuffer.wrap(pb).order(java.nio.ByteOrder.LITTLE_ENDIAN);
            for (int i = 0; i < n; i++) { begins[i] = bb.getInt(i * 12); ends[i] = bb.getInt(i * 12 + 4); }
        }

        for (MemoryBlock b : mem.getBlocks()) {
            if (!b.isExecute() || !b.isInitialized()) continue;
            byte[] buf = new byte[(int) b.getSize()];
            b.getBytes(b.getStart(), buf);
            long start = b.getStart().getOffset();
            java.nio.ByteBuffer bb = java.nio.ByteBuffer.wrap(buf).order(java.nio.ByteOrder.LITTLE_ENDIAN);
            for (int i = 0; i + 4 <= buf.length; i++) {
                int disp = bb.getInt(i);
                for (int imm : new int[] {0, 1, 4}) {
                    long t = start + i + 4 + imm + disp;
                    String name = targets.get(t);
                    if (name != null) {
                        long at = start + i;
                        int rva = (int) (at - base);
                        String fn = "?";
                        int lo = 0, hi = begins.length - 1;
                        while (lo <= hi) {
                            int mid = (lo + hi) >>> 1;
                            if (begins[mid] <= rva) { lo = mid + 1; } else { hi = mid - 1; }
                        }
                        if (hi >= 0 && rva < ends[hi]) fn = String.format("0x%x", base + begins[hi]);
                        println(String.format("REF %s from 0x%x imm=%d func=%s", name, at, imm, fn));
                    }
                }
            }
        }
    }
}
