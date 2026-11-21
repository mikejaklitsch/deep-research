// Basic blocks of functions, for branch coverage. Usage: -postScript BlockStarts.java OUTFILE 0xADDR...
// OUTFILE lines: fn<TAB>block_start<TAB>block_end_inclusive<TAB>succ,succ (hex, preferred base; succ "-" = none)
//   and fn<TAB>call<TAB>addr<TAB>length for every call instruction in the body (direct or indirect)
import ghidra.app.script.GhidraScript;
import ghidra.program.model.block.*;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import java.io.PrintWriter;

public class BlockStarts extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        BasicBlockModel m = new BasicBlockModel(currentProgram);
        try (PrintWriter w = new PrintWriter(a[0])) {
            for (int i = 1; i < a.length; i++) {
                Function f = getFunctionAt(toAddr(a[i]));
                if (f == null) { println("no function at " + a[i]); continue; }
                CodeBlockIterator it = m.getCodeBlocksContaining(f.getBody(), monitor);
                while (it.hasNext()) {
                    CodeBlock b = it.next();
                    StringBuilder s = new StringBuilder();
                    CodeBlockReferenceIterator d = b.getDestinations(monitor);
                    while (d.hasNext()) {
                        CodeBlockReference r = d.next();
                        if (!r.getFlowType().isCall() && f.getBody().contains(r.getDestinationAddress()))
                            s.append(s.length() > 0 ? "," : "").append(r.getDestinationAddress().toString());
                    }
                    w.println(f.getEntryPoint() + "\t" + b.getMinAddress() + "\t" + b.getMaxAddress() + "\t" + (s.length() > 0 ? s : "-"));
                }
                InstructionIterator ii = currentProgram.getListing().getInstructions(f.getBody(), true);
                while (ii.hasNext()) {
                    Instruction in = ii.next();
                    if (in.getFlowType().isCall())
                        w.println(f.getEntryPoint() + "\tcall\t" + in.getAddress() + "\t" + in.getLength());
                }
            }
        }
    }
}
