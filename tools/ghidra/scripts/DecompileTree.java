// Decompile functions and their callees (breadth first) in one run. Creates functions when missing.
// Skips functions whose output file already exists. Writes f_<addr>.c and appends edges to calls.tsv.
// Args: <outdir> <depth> <maxfuncs> <addr> [addr...]
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import java.io.*;
import java.util.*;

public class DecompileTree extends GhidraScript {
    Function fn(Address a) {
        Function f = getFunctionAt(a);
        if (f == null) {
            new DisassembleCommand(a, null, true).applyTo(currentProgram, monitor);
            new CreateFunctionCmd(a).applyTo(currentProgram, monitor);
            f = getFunctionAt(a);
        }
        return f;
    }
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        File outDir = new File(args[0]); outDir.mkdirs();
        int depth = Integer.parseInt(args[1]), max = Integer.parseInt(args[2]);
        DecompInterface d = new DecompInterface();
        d.setOptions(new DecompileOptions());
        d.openProgram(currentProgram);
        ArrayDeque<Object[]> q = new ArrayDeque<>();
        Set<Long> seen = new HashSet<>();
        for (int i = 3; i < args.length; i++) q.add(new Object[]{toAddr(args[i]), 0});
        int n = 0;
        try (PrintWriter edges = new PrintWriter(new FileWriter(new File(outDir, "calls.tsv"), true))) {
            while (!q.isEmpty() && n < max) {
                Object[] e = q.poll(); Address a = (Address) e[0]; int lvl = (Integer) e[1];
                if (!seen.add(a.getOffset())) continue;
                File out = new File(outDir, "f_" + Long.toHexString(a.getOffset()) + ".c");
                Function f = fn(a);
                if (f == null) { println("no function at " + a); continue; }
                DecompileResults r = d.decompileFunction(f, 300, monitor);
                if (!r.decompileCompleted()) { println("FAILED " + a + " " + r.getErrorMessage()); continue; }
                if (!out.exists()) {
                    try (PrintWriter w = new PrintWriter(out)) { w.print(r.getDecompiledFunction().getC()); }
                    n++;
                }
                if (lvl >= depth) continue;
                HighFunction hf = r.getHighFunction();
                Iterator<PcodeOpAST> ops = hf.getPcodeOps();
                Set<Long> callees = new LinkedHashSet<>();
                while (ops.hasNext()) {
                    PcodeOpAST op = ops.next();
                    if (op.getOpcode() == PcodeOp.CALL && op.getInput(0).isAddress()) callees.add(op.getInput(0).getAddress().getOffset());
                }
                for (Long c : callees) {
                    edges.println(Long.toHexString(a.getOffset()) + "\t" + Long.toHexString(c));
                    q.add(new Object[]{toAddr(c), lvl + 1});
                }
            }
        }
        println("decompiled " + n + " new functions; queue left " + q.size());
    }
}
