// Find the vtable of an MSVC x64 class through RTTI and print its entries.
// Args: <mangled type name, e.g. .?AVCFoo@@> [entries=12]
// TypeDescriptor: { pVFTable(8), spare(8), name[] } -> name at TD+0x10.
// CompleteObjectLocator: { sig(4), offset(4), cdOffset(4), TD RVA(4), CHD RVA(4), self RVA(4) }.
// vtable[-1] holds the absolute address of the COL.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.mem.*;

public class FindVtable extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        int entries = args.length > 1 ? Integer.parseInt(args[1]) : 12;
        Memory mem = currentProgram.getMemory();
        long base = currentProgram.getImageBase().getOffset();
        Address name = mem.findBytes(mem.getMinAddress(), (args[0] + "\0").getBytes("US-ASCII"), null, true, monitor);
        if (name == null) { println("name not found"); return; }
        long td = name.getOffset() - 0x10;
        int tdRva = (int) (td - base);
        println(String.format("TD 0x%x rva 0x%x", td, tdRva));
        for (MemoryBlock b : mem.getBlocks()) {
            if (!b.isInitialized() || b.isExecute()) continue;
            byte[] buf = new byte[(int) b.getSize()];
            b.getBytes(b.getStart(), buf);
            java.nio.ByteBuffer bb = java.nio.ByteBuffer.wrap(buf).order(java.nio.ByteOrder.LITTLE_ENDIAN);
            long s = b.getStart().getOffset();
            for (int i = 12; i + 12 <= buf.length; i += 4) {
                if (bb.getInt(i) != tdRva) continue;
                int col = i - 12;
                if (bb.getInt(col) != 1) continue;               // x64 COL signature
                long colAddr = s + col;
                if (bb.getInt(col + 20) != (int) (colAddr - base)) continue;  // self RVA
                println(String.format("COL 0x%x offset=%d", colAddr, bb.getInt(col + 4)));
                // vtable: an 8-byte slot holding colAddr; vtable starts right after it
                for (MemoryBlock b2 : mem.getBlocks()) {
                    if (!b2.isInitialized() || b2.isExecute()) continue;
                    byte[] buf2 = new byte[(int) b2.getSize()];
                    b2.getBytes(b2.getStart(), buf2);
                    java.nio.ByteBuffer bb2 = java.nio.ByteBuffer.wrap(buf2).order(java.nio.ByteOrder.LITTLE_ENDIAN);
                    for (int j = 0; j + 8 <= buf2.length; j += 8) {
                        if (bb2.getLong(j) != colAddr) continue;
                        long vt = b2.getStart().getOffset() + j + 8;
                        StringBuilder sb = new StringBuilder(String.format("VTABLE 0x%x:", vt));
                        for (int k = 0; k < entries && j + 8 + k * 8 + 8 <= buf2.length; k++)
                            sb.append(String.format(" [%d]0x%x", k, bb2.getLong(j + 8 + k * 8)));
                        println(sb.toString());
                    }
                }
            }
        }
    }
}
