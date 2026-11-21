// Write every function: entry, size, name, then the entries it calls. Usage: -postScript ExportFunctions.java OUTFILE
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import java.io.PrintWriter;

public class ExportFunctions extends GhidraScript {
    @Override
    public void run() throws Exception {
        PrintWriter w = new PrintWriter(getScriptArgs()[0]);
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        int n = 0;
        while (it.hasNext()) {
            Function f = it.next();
            if (f.isExternal()) continue;
            StringBuilder sb = new StringBuilder();
            sb.append(f.getEntryPoint()).append(' ').append(f.getBody().getNumAddresses()).append(' ').append(f.getName())
              .append(f.isThunk() ? " T" : " F");
            for (Function c : f.getCalledFunctions(monitor)) sb.append(' ').append(c.getEntryPoint());
            w.println(sb);
            n++;
        }
        w.close();
        println("EXPORTED " + n);
    }
}
