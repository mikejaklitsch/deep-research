// Find each given ASCII string in memory and print every reference to it,
// with the containing function. Also prints references to any address given
// as 0x... (for globals).
// Args: <string or 0xaddr> [...]
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.mem.*;

public class FindStringRefs extends GhidraScript {
    @Override
    public void run() throws Exception {
        Memory mem = currentProgram.getMemory();
        ReferenceManager rm = currentProgram.getReferenceManager();
        for (String arg : getScriptArgs()) {
            if (arg.startsWith("0x")) {
                report(rm, toAddr(arg), arg);
                continue;
            }
            byte[] pat = (arg + "\0").getBytes("US-ASCII");
            Address start = mem.getMinAddress();
            int found = 0;
            while (start != null && found < 20) {
                Address hit = mem.findBytes(start, pat, null, true, monitor);
                if (hit == null) break;
                // Require a string start: previous byte is NUL or the hit is at a block start.
                boolean ok = true;
                try { ok = mem.getByte(hit.subtract(1)) == 0; } catch (Exception e) { }
                if (ok) {
                    found++;
                    report(rm, hit, arg);
                }
                start = hit.add(1);
            }
            if (found == 0) println("STRING " + arg + " not found");
        }
    }

    private void report(ReferenceManager rm, Address a, String label) {
        println("TARGET " + label + " @ " + a);
        int n = 0;
        for (Reference r : rm.getReferencesTo(a)) {
            Address from = r.getFromAddress();
            Function f = getFunctionContaining(from);
            println("  ref from " + from + " in " + (f == null ? "?" : f.getName() + " @ " + f.getEntryPoint()));
            if (++n >= 40) { println("  ..."); break; }
        }
        if (n == 0) println("  (no references)");
    }
}
