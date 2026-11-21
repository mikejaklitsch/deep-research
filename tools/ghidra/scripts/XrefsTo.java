// Print every reference to each address given, with the function containing the reference.
// Usage: -postScript XrefsTo.java 0xADDR [0xADDR...]
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;

public class XrefsTo extends GhidraScript {
    @Override
    public void run() throws Exception {
        for (String a : getScriptArgs()) {
            Address addr = toAddr(a);
            for (Reference r : getReferencesTo(addr)) {
                Function f = getFunctionContaining(r.getFromAddress());
                println("XREF " + a + " <- " + r.getFromAddress() + " " + r.getReferenceType() + " in "
                        + (f == null ? "?" : f.getName() + "@" + f.getEntryPoint()));
            }
        }
    }
}
