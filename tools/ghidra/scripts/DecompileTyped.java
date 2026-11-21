// Decompile with our struct layouts applied in memory (run with -readOnly so nothing is saved).
// Args: <outdir> <fields.tsv> <sigs.tsv> <addr> [addr...]
// fields.tsv: Struct<TAB>offset_hex<TAB>type<TAB>name   (type: int uint float byte bool short ushort vec3 ptr ptr:Struct)
// sigs.tsv:   addr_hex<TAB>slot<TAB>Struct              (slot: this = ECX, 1..n = stack param N, ret = return; Struct "-" = untyped this)
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.lang.Register;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import java.io.*;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import java.util.*;

public class DecompileTyped extends GhidraScript {
    Map<String, StructureDataType> structs = new LinkedHashMap<>();
    Map<String, Structure> live = new HashMap<>();
    DataTypeManager dtm;

    DataType prim(String t) {
        switch (t) {
            case "int": return IntegerDataType.dataType;
            case "uint": return UnsignedIntegerDataType.dataType;
            case "float": return FloatDataType.dataType;
            case "byte": return ByteDataType.dataType;
            case "bool": return BooleanDataType.dataType;
            case "short": return ShortDataType.dataType;
            case "ushort": return UnsignedShortDataType.dataType;
            case "ptr": return new PointerDataType(VoidDataType.dataType);
        }
        return null;
    }

    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        File outDir = new File(a[0]); outDir.mkdirs();
        dtm = currentProgram.getDataTypeManager();
        List<String[]> rows = new ArrayList<>();
        Map<String, Integer> size = new HashMap<>();
        for (String l : readLines(a[1])) {
            String[] p = l.split("\t");
            if (p.length < 4 || l.startsWith("#")) continue;
            rows.add(p);
            int off = Integer.parseInt(p[1].replace("0x", ""), 16);
            int sz = p[2].equals("vec3") ? 12 : (p[2].startsWith("byte") || p[2].equals("bool")) ? 1 : p[2].contains("short") ? 2 : 4;
            size.merge(p[0], off + sz, Math::max);
        }
        int tx = currentProgram.startTransaction("typed");
        StructureDataType v3 = new StructureDataType("Vec3", 0);
        v3.add(FloatDataType.dataType, "x", null); v3.add(FloatDataType.dataType, "y", null); v3.add(FloatDataType.dataType, "z", null);
        DataType vec3 = dtm.addDataType(v3, DataTypeConflictHandler.REPLACE_HANDLER);
        // pass 1: empty structs of the right size, so pointers can refer to them
        for (Map.Entry<String, Integer> e : size.entrySet()) {
            StructureDataType s = new StructureDataType(e.getKey(), (e.getValue() + 3) & ~3);
            live.put(e.getKey(), (Structure) dtm.addDataType(s, DataTypeConflictHandler.REPLACE_HANDLER));
        }
        // pass 2: fields
        for (String[] p : rows) {
            Structure s = live.get(p[0]);
            int off = Integer.parseInt(p[1].replace("0x", ""), 16);
            DataType t = p[2].equals("vec3") ? vec3 : p[2].startsWith("ptr:") && live.containsKey(p[2].substring(4))
                    ? new PointerDataType(live.get(p[2].substring(4))) : prim(p[2]);
            if (t == null) t = prim("int");
            try { s.replaceAtOffset(off, t, t.getLength(), p[3], p.length > 4 ? p[4] : null); }
            catch (Exception ex) { println("field skip " + p[0] + " " + p[1] + " " + ex.getMessage()); }
        }
        Register ecx = currentProgram.getRegister("ECX");
        Map<Long, List<String[]>> sigs = new HashMap<>();
        for (String l : readLines(a[2])) {
            String[] p = l.split("\t");
            if (p.length < 3 || l.startsWith("#") || !(live.containsKey(p[2]) || p[2].equals("-"))) continue;
            sigs.computeIfAbsent(Long.parseLong(p[0].replace("0x", ""), 16), k -> new ArrayList<>()).add(p);
        }
        DecompInterface d = new DecompInterface();
        d.setOptions(new DecompileOptions());
        d.openProgram(currentProgram);
        int applied = 0;
        for (Map.Entry<Long, List<String[]>> e : sigs.entrySet()) {
            Function f = fn(toAddr(e.getKey()));
            if (f == null) continue;
            try {
                if (f.getParameterCount() == 0) {
                    DecompileResults r0 = d.decompileFunction(f, 120, monitor);
                    if (r0.getHighFunction() != null)
                        HighFunctionDBUtil.commitParamsToDatabase(r0.getHighFunction(), false,
                                HighFunctionDBUtil.ReturnCommitOption.NO_COMMIT, SourceType.ANALYSIS);
                }
                List<Variable> ps = new ArrayList<>();
                String thisT = null, retT = null; Map<Integer, String> pt = new HashMap<>();
                for (String[] p : e.getValue()) {
                    if (p[1].equals("this")) thisT = p[2];
                    else if (p[1].equals("ret")) retT = p[2];
                    else pt.put(Integer.parseInt(p[1]), p[2]);
                }
                if (thisT != null)
                    ps.add(new ParameterImpl("this", thisT.equals("-") ? new PointerDataType(VoidDataType.dataType)
                            : new PointerDataType(live.get(thisT)), new VariableStorage(currentProgram, ecx), currentProgram));
                int i = 0;
                for (Parameter q : f.getParameters()) {
                    if (q.getRegister() != null && q.getRegister().equals(ecx)) continue;
                    i++;
                    DataType dt = pt.containsKey(i) ? new PointerDataType(live.get(pt.get(i))) : q.getDataType();
                    ps.add(new ParameterImpl(q.getName(), dt, q.getVariableStorage(), currentProgram));
                }
                Parameter ret = f.getReturn();
                if (retT != null && !retT.equals("-"))
                    ret = new ReturnParameterImpl(new PointerDataType(live.get(retT)),
                            new VariableStorage(currentProgram, currentProgram.getRegister("EAX")), currentProgram);
                f.updateFunction(thisT != null ? "__thiscall" : f.getCallingConventionName(), ret, ps,
                        Function.FunctionUpdateType.CUSTOM_STORAGE, true, SourceType.USER_DEFINED);
                applied++;
            } catch (Exception ex) { println("sig skip " + Long.toHexString(e.getKey()) + " " + ex.getMessage()); }
        }
        println("structs " + live.size() + " sigs " + applied);
        d.flushCache();
        for (int i = 3; i < a.length; i++) {
            Function f = fn(toAddr(a[i]));
            if (f == null) { println("no function at " + a[i]); continue; }
            DecompileResults r = d.decompileFunction(f, 300, monitor);
            String c = r.decompileCompleted() ? r.getDecompiledFunction().getC() : ("FAILED: " + r.getErrorMessage());
            try (PrintWriter w = new PrintWriter(new File(outDir, "f_" + a[i].replace("0x", "") + ".c"))) { w.print(c); }
        }
        currentProgram.endTransaction(tx, false);
    }

    Function fn(Address a) {
        Function f = getFunctionAt(a);
        if (f == null) {
            new DisassembleCommand(a, null, true).applyTo(currentProgram, monitor);
            new CreateFunctionCmd(a).applyTo(currentProgram, monitor);
            f = getFunctionAt(a);
        }
        return f;
    }

    List<String> readLines(String path) throws IOException {
        List<String> out = new ArrayList<>();
        try (BufferedReader r = new BufferedReader(new FileReader(path))) { String l; while ((l = r.readLine()) != null) out.add(l); }
        return out;
    }
}
