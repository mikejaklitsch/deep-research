// Print the function containing each address: name, entry, body range. Usage: -postScript FuncAt.java 0xADDR...
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class FuncAt extends GhidraScript {
    @Override
    public void run() throws Exception {
        for (String a : getScriptArgs()) {
            Function f = getFunctionContaining(toAddr(a));
            println("FUNC " + a + " in " + (f == null ? "none" : f.getName() + " entry " + f.getEntryPoint() + " body " + f.getBody().getMinAddress() + "-" + f.getBody().getMaxAddress()));
        }
    }
}
