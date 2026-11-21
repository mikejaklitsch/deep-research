// Decompile the function CONTAINING each given address (any address inside it) and write C to outdir.
// Output file named f_<entry>.c; prints "addr -> entry". Args: <outdir> <addr> [addr...]
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import java.io.*;

public class DecompileContaining extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        File outDir = new File(args[0]);
        outDir.mkdirs();
        DecompInterface d = new DecompInterface();
        d.setOptions(new DecompileOptions());
        d.openProgram(currentProgram);
        for (int i = 1; i < args.length; i++) {
            Function f = getFunctionContaining(toAddr(args[i]));
            if (f == null) { println(args[i] + " -> no function"); continue; }
            DecompileResults r = d.decompileFunction(f, 300, monitor);
            String c = r.decompileCompleted() ? r.getDecompiledFunction().getC() : ("FAILED: " + r.getErrorMessage());
            String name = "f_" + f.getEntryPoint().toString().replaceFirst("^0+", "") + ".c";
            try (PrintWriter w = new PrintWriter(new File(outDir, name))) { w.print(c); }
            println(args[i] + " -> " + f.getEntryPoint() + " " + name + " " + c.length());
        }
    }
}
