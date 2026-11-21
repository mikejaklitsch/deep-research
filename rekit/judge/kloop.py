"""Kernel loop (port of ntw-ai-bridge tools/kloop.py and tools/kfeed.py, kept whole: all of it reads and writes one
status file). Hands-off: record, translate (Haiku), judge, repair the spec, accept. Run in the background.

    rk [-t TARGET] kloop [--rounds N] [--jobs N] [--only ADDR,...] [--deepen] [--sentinels] [--feed N]
                         [--root DIR] [--kernels DIR] [--status FILE] [--tools DIR]
    rk [-t TARGET] kfeed [--max 100] [--depth 3] [--min-size 8] [--max-size 1500] [--dry] [--chaos]
                         [--root DIR] [--kernels DIR] [--status FILE]

Paths default from the target's [data] table: kernels_dir, kernels_status, and root (the project the lab and judge
tools run in; recordings are root-relative runs/rec/TAG). --tools is the folder of rec_lab.sh (it runs the game, so it
stays a program), default ROOT/tools. Replay, spec, spec repair, mutation, sentinels and the kfeed call tree are the
rekit ports, called in process (Cfg holds one injectable callable for each).

Inputs:
  KDIR/queue.tsv      ADDR LAB : functions to translate and the lab that reaches them. A function with no
                      KDIR/registry.tsv row gets one from its decompile's return type.
  LABS below          lab name -> variants (lab commands for rec_lab.sh), each reaching other branches.
                      chaos<SEED>: one seeded random battle (tools/chaos_lab.py), queued by kfeed --chaos.
State: the status file (ADDR STATE REC TRIES NOTE), rewritten after every step. REC is a comma list of
recordings whose cases are pooled. States:
  new -> recorded -> (translate) -> accepted | partial | dev_fail | held_fail | gap (spec repaired, needs a new
  recording) -> stuck (after MAX_TRIES translations). partial = both splits pass but some blocks never ran: the
  kernel is unproven there. A partial function is recorded again under the lab's next variant and re-checked over
  the pooled cases; it stays partial once every variant is tried.
Each round: one game run per (lab, variant) for every function that needs recording; then every function that has a
kernel is checked again over its cases (a new recording may make it pass or fail); then one translator wave over the
rest; then the lead checks: held-out split, spec repair, mutation score. A function is accepted when both splits pass
and every block ran; the mutation score is a note (survivors are edges the cases never reach), not a gate.
Translators go through rekit.waves (Cfg.cmd is injectable; tests use a stub)."""
import argparse, collections, contextlib, dataclasses, io, os, random, re, subprocess, threading, time
from pathlib import Path

from .. import waves


class Cfg:
    """Where the loop reads and writes, and how it runs the outside tools. Tests build one over a copy.
    replay, spec, spec_repair, mutate (functions) and sentinel (module) default to the rekit ports; a test may pass
    stubs for the ones that need a cargo-built kernel."""
    def __init__(self, root, kdir=None, status=None, tools=None, nav=None, cargo=None, cmd=None, target=None,
                 brief="~/ntw-ai-bridge/re/briefs/translate.md", sleep=time.sleep, index=None, replay=None,
                 spec=None, spec_repair=None, mutate=None, sentinel=None):
        from . import mutate as mu, rec, replay as rp, sentinel as se, spec_repair as sr
        self.root = Path(root)
        self.kdir = Path(kdir) if kdir else self.root / "kernels"
        self.status = Path(status) if status else self.kdir / "status.tsv"
        self.tools = Path(tools) if tools else self.root / "tools"
        self.nav = nav or os.path.expanduser("~/tools/ntw-nav")
        self.cargo = cargo or os.path.expanduser("~/.cargo/bin/cargo")
        self.cmd, self.target, self.brief, self.sleep = cmd, target, brief, sleep
        self.index = index      # kfeed: () -> navigator index (default rekit.nav.Index of the target)
        self.replay, self.spec = replay or rp.replay, spec or rec.spec
        self.spec_repair, self.mutate, self.sentinel = spec_repair or sr.run, mutate or mu.run, sentinel or se
        self._t = None

    def t(self):
        """The target with its [data] kernel and recording paths set to this loop's folders (the ports read them)."""
        if self._t is None:
            from .. import target as T
            t = self.target or T.load()
            self._t = dataclasses.replace(t, data={**t.data, "kernels_dir": str(self.kdir), "root": str(self.root),
                                                   "kernels_status": str(self.status),
                                                   "recordings": str(self.root / "runs/rec")})
        return self._t

    def dirs(self, rec):
        """A comma list of root-relative recordings as folders."""
        return [self.root / d for d in rec.split(",") if d]


ENV = threading.Lock()   # the ports read KBIN, REPLAY_LEAD and REPLAY_PROBE from os.environ (mutate and spec_repair
                         # set them too): one port call at a time may change the environment


@contextlib.contextmanager
def _env(**kw):
    with ENV:
        saved = {k: os.environ.get(k) for k in kw}
        os.environ.update(kw)
        try:
            yield
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


def kbin(a):
    return f"/tmp/kt_{a}/release/ntw_kernels"


C = None   # the Cfg of the running loop (set by run(), kfeed())
Q = ST = CNT = SENT_HITS = None

MAX_TRIES = 1   # was 3: of 172 retranslations of a failed kernel on 2026-11-06, 1 passed (partial)
GAPS = collections.Counter()   # spec repairs per function (persisted, KDIR/counters.tsv)
FIRE = ("Inf_Light_British_Light_Foot:Inf_Line_French_Fusiliers:40,Inf_Line_British_Foot:Inf_Line_French_Fusiliers:80,"
        "Inf_Light_British_Light_Foot:Inf_Line_French_Fusiliers:120:40")
CHARGE = "Inf_Line_British_Foot:Inf_Line_French_Fusiliers:60::::charge,Inf_Light_British_Light_Foot:Inf_Line_French_Fusiliers:60::::charge"
FIRE2 = ("Inf_Skirm_British_95th:Inf_Line_French_Fusiliers:50,Inf_Light_British_Light_Foot:Inf_Line_French_Fusiliers:60::::skirm,"
         "Inf_Line_British_Foot:Inf_Line_French_Fusiliers:70:::90,Inf_Line_British_Foot:Inf_Line_French_Fusiliers:60::::square")
ART = ("Art_Foot_French_12_lber:Inf_Line_British_Foot:200:20,Art_Foot_French_12_lber:Inf_Line_British_Foot:300:20,"
       "Art_Foot_French_6_lber:Inf_Line_British_Foot:250:20")   # guns on the French side (--flip); targets spawn in --fzone
CAV = "Cav_Heavy_British_Dragoons:Inf_Line_French_Fusiliers:80::::charge,Cav_Light_British_Light_Dragoons:Inf_Line_French_Fusiliers:80::::charge"
CHARGE2 = ("Inf_Line_British_Foot:Inf_Line_French_Fusiliers:44::::wdraw,Inf_Line_British_Foot:Inf_Line_French_Fusiliers:44::::wchase,"
           "Inf_Light_British_Light_Foot:Inf_Line_French_Fusiliers:40::::charge")
# variety: other target bodies (horses, camels, gun crews, light infantry) and other shooters, for body/state switches
# no lab reached (Fencibles left out: the battle never loaded with them, 2026-11-05) (+0x1d8 values 9/0xf/0x11/0x1a/0x1b, re/reach/*.md). UNVERIFIED which of them each unit class sets.
VAR = ("Inf_Line_British_Foot:Cav_Heavy_French_Cuirassiers:60,Inf_Line_British_Foot:Cav_Miss_French_Dromedary_Cavalry:60,"
       "Inf_Skirm_British_Rifles:Art_Foot_French_6_lber:80,Inf_Line_British_Foot:Cav_Light_French_5e_Hussards:60,"
       "Inf_Skirm_British_Rifles:Inf_Line_French_Fusiliers:118")   # rifle range 125: 6a6400's 100-150 m shot bin
# left out: a lancer target, Coldstream at Chasseurs, Fencibles; with them the battle never loaded (3 trials,
# 2026-11-05; the first three lanes alone ran). Which unit broke it is not known.
ART3 = ("Art_Foot_French_12_lber:Inf_Line_British_Foot:350,Art_Foot_French_12_lber:Inf_Line_British_Foot:450,"
        "Art_Foot_French_12_lber:Inf_Line_British_Foot:550")   # long range (12-lber effective 600): 6a6400's 300-1000 m bins
ART2 = ("Art_Foot_French_6_In_Howitzer:Inf_Line_British_Foot:250:20,Art_Fix_French_Rocket_Troop:Inf_Line_British_Foot:250:20,"
        "Art_Foot_French_12_lber:Cav_Heavy_British_Dragoon_Guards:250")   # shells, rockets, roundshot at horses (--flip)
CAV2 = ("Cav_Heavy_British_Dragoon_Guards:Cav_Heavy_French_Cuirassiers:80::::charge,Cav_Light_British_10th_Hussars:Art_Foot_French_6_lber:80::::charge,"
        "Inf_Elite_British_Coldstream_Guards:Inf_Gren_French_Grenadiers:60::::charge,Cav_Heavy_British_Dragoons:Cav_Miss_French_Dromedary_Cavalry:80::::charge")
FL = ["python3", "tools/fire_lanes.py"]
# garrison fire then a melee storm of the house (hb_ligny farmhouse02; settings of the terrain-re.md storm labs; trial kv_gar2 ran)
GAR = ["python3", "tools/garrison_lab.py", "--map", "hb_ligny", "--house=-159.4,-239.6", "--dist", "70", "--back", "20",
       "--lat", "200", "--west", "--secs", "30", "--assault", "45", "--melee", "--via-defend"]


class Labs(dict):
    """chaos<SEED> labs (tools/chaos_lab.py, queued by kfeed --chaos) resolve from their name."""
    def __missing__(self, lab):
        m = re.fullmatch(r"chaos(\d+)", lab)
        if not m:
            raise KeyError(lab)
        return [["python3", "tools/chaos_lab.py", "--seed", m.group(1), "--minutes", "6"]]


LABS = Labs({   # UNVERIFIED which branches each variant reaches; the replay block report says
    "fire": [FL + ["--tests", FIRE, "--secs", "30"],
             FL + ["--tests", FIRE2, "--secs", "40", "--tfire"],           # skirm, side-on, square, return fire
             FL + ["--tests", ART, "--secs", "30", "--flip", "--fzone", "180,360"],    # artillery (trial ran 2026-11-05)
             GAR,                                                           # fire from and at a garrisoned house
             FL + ["--tests", VAR, "--secs", "30"],                                    # other target bodies
             FL + ["--tests", ART2, "--secs", "30", "--flip", "--fzone", "180,360"],   # howitzer, rockets, guns at horses
             FL + ["--tests", ART3, "--secs", "40", "--flip", "--fzone", "330,580"]],  # long-range roundshot
    "charge": [FL + ["--tests", CHARGE, "--secs", "35"],
               FL + ["--tests", CHARGE2, "--secs", "45", "--wd-at", "15"],                          # withdraw, chase
               FL + ["--tests", CAV, "--secs", "35"],                                               # cavalry charges
               GAR,                                                                                 # storming a house
               FL + ["--tests", CAV2, "--secs", "40"]],                                             # cavalry and guards melee
})
RECFAIL = collections.Counter()   # recordings in a row that never ran, per lab (persisted)
RECMISS = collections.Counter()   # repair re-records that never reached the function (persisted)
# Functions whose battles keep dying (2026-11-06): e142b0 (Lua binding, iterates the events table) rode 5 battles and
# all 5 died seconds after arming, with no crash report; the "died" branch below kept it queued, so it would have killed
# every battle it rode. A function in KILL_AT died battles and no normal end is parked. Counted from battles on DLL v7d
# (KILL_FROM on): earlier deaths were the stub-swap bug. UNVERIFIED threshold.
# Shared blame (2026-11-06 19:05): batches ride in a fixed order, so after a death the same 100 functions rode again and
# all were parked together (24 batch-mates of three chaos80 deaths). Each died battle now splits one unit of blame over
# its functions with no normal end; on the 40 battles since KILL_FROM e142b0 scores 4.05, every other function <= 0.25.
# Suspects (a death, no normal end) ride at most SUSPECTS per battle, picked at random, so a dying batch gets split.
# UNVERIFIED thresholds.
KILL_AT, KILL_FROM, BLAME_AT, SUSPECTS = 3, "1106_151000", 1.5, 20
DEATHS = collections.Counter()   # died battles per function
ENDS = collections.Counter()     # battles per function that ended normally
DIED = []                        # function sets of died battles
BLAME = {}
# Fault addresses (2026-11-09): rec_lab.sh keeps a battle's new ai_crash_log.txt lines in runs/rec/TAG/crash_log.txt
# (DLL v7g stamps each AV with a time). A died battle's first AV eip is its fault; FAULTS counts died battles per
# fault and FAULT_FNS keeps the functions each such battle carried, so a fault that repeats shows the functions all
# its battles had in common. Deaths with no AV logged (the process just exits) count under "none".
FAULTS = collections.Counter()
FAULT_FNS = {}


def fault(name):
    """The first AV eip in runs/rec/NAME/crash_log.txt, or "none"."""
    f = C.root / "runs/rec" / name / "crash_log.txt"
    m = re.search(r"^AV eip ([0-9a-f]+)", f.read_text(errors="replace"), re.M) if f.exists() else None
    return m.group(1) if m else "none"


def tally(name, died):
    """Count one finished battle (runs/rec/NAME) for every function in its spec; returns those functions."""
    sp = C.root / "runs/rec" / name / "spec.txt"
    if "_".join(name.split("_")[-2:]) < KILL_FROM or not sp.exists():
        return set()
    fs = {l.split()[1].lstrip("0") for l in open(sp) if l.startswith("F ")}
    (DEATHS if died else ENDS).update(fs)
    if died:
        DIED.append(fs)
        e = fault(name)
        FAULTS[e] += 1
        FAULT_FNS.setdefault(e, []).append(fs)
    BLAME.clear()
    for d in DIED:
        sus = [x for x in d if not ENDS[x]]
        for x in sus:
            BLAME[x] = BLAME.get(x, 0) + 1 / len(sus)
    return fs


def suspect(x):
    x = x.lstrip("0")
    return DEATHS[x] > 0 and not ENDS[x]


def killer(x):
    x = x.lstrip("0")
    return DEATHS[x] >= KILL_AT and not ENDS[x] and BLAME.get(x, 0) >= BLAME_AT


def park_killer(s, x):
    """Park a battle killer that still needs battles; accepted and partial ones are only kept out of revisits."""
    if s["state"] not in ("accepted", "partial", "stuck"):
        s.update(state="stuck", note=f"battles die when it is recorded ({DEATHS[x]} of {DEATHS[x]})" + "; " + s["note"][:150])
        return True
    return False


LIVE = 300   # feed below this many functions waiting for a battle (one battle records up to 400); UNVERIFIED best depth
BATCH = 100    # functions per battle
REVISIT = 20   # partial / weakly tested functions added to each chaos battle, on a seed not yet recorded for them
WEAK = 0.6     # accepted with a mutation score below this counts as weakly tested (UNVERIFIED cut)
FEW = 3        # accepted on this many recorded cases or fewer counts as weakly tested (UNVERIFIED cut; 2026-11-09:
               # 42 accepted functions had 1 case, 83 had 3 or fewer, and only those with a low score were revisited)
MUT_JOBS = 2   # mutation tests side by side, at nice 19
EXTRA_BUDGET = 2000  # repair lines (KDIR/spec_extra.tsv) per battle; UNVERIFIED: was 600. One seed-1 battle each way
                    # with 1981 lines in 100 functions (2026-11-09): ReadProcessMemory reads 0.40 us each, 2405 ms in 74 s;
                    # DLL v7g in-process reads 0.07 us each, 288 ms in 183 s (0.16% of the battle). Raised only to
                    # what was measured; the per-trap exception dispatch (6.7 us) is now the recorder's main cost
BACKLOG = 800   # and below this many in flight in all (waiting for a battle or for Haiku)


def few(s):
    """Accepted on FEW cases or fewer (the note starts with PASS/CASES)."""
    m = re.match(r"(\d+)/(\d+);", s["note"]) if s["state"] == "accepted" else None
    return bool(m and int(m.group(2)) <= FEW)


def weak(s):
    """Partial (some branches never ran), or accepted on few cases or with a low mutation score: worth a recording on
    another seed. Each seed is tried once (seed_tried), and a revisit that adds cases is checked again over the pooled
    cases, so the count in the note grows and the weakness ends."""
    if s["state"] == "partial" or few(s):
        return True
    m = re.search(r"(\d+)/(\d+) mutants caught", s["note"]) if s["state"] == "accepted" else None
    return bool(m and int(m.group(2)) and int(m.group(1)) / int(m.group(2)) < WEAK)


def seed_tried(s, sd):
    return any(re.match(rf"runs/rec/chaos{sd}0_", d) for d in s["rec"].split(",")) or f"lab chaos{sd} never" in s["note"]


# Sentinels (2026-11-06, --sentinels, DLL v7f): every battle traps the blocks partial functions never ran (one-shot,
# sentinel.py). A hit on seed SD makes that function due for a revisit on SD until it has a recording there newer
# than the hit. KDIR/sentinel_hits.tsv: fn block lab tag ms. UNVERIFIED that the branch recurs in the revisit.
HITS = {}   # fn -> {seed: newest hit time MMDD_HHMMSS}


def hits_load():
    if SENT_HITS.exists():
        for l in open(SENT_HITS):
            p = l.split()
            if len(p) >= 4 and not l.startswith("#") and p[2].startswith("chaos"):
                t = "_".join(p[3].split("_")[-2:])
                d = HITS.setdefault(p[0], {})
                d[p[2][5:]] = max(d.get(p[2][5:], ""), t)


def sentinel_due(s, x, sd):
    t = HITS.get(x, {}).get(sd)
    if not t:
        return False
    return not any((m := re.match(rf"runs/rec/chaos{sd}\d_(\d{{4}}_\d{{6}})", d)) and m.group(1) > t for d in s["rec"].split(","))


def variants_tried(lab, rec):
    """Variant numbers already in a function's recordings (tag LAB<v>_time; older tags count as variant 0)."""
    out = set()
    for d in rec.split(","):
        m = re.match(rf"runs/rec/{lab}(\d+)_", d)
        if d:
            out.add(int(m.group(1)) if m else 0)
    return out


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def load():
    q = [l.split() for l in open(Q) if l.strip() and not l.startswith("#")]
    st = {}
    if ST.exists():
        for l in open(ST):
            p = l.rstrip("\n").split("\t")
            if len(p) >= 4 and not l.startswith("#"):
                st[p[0]] = {"state": p[1], "rec": p[2], "tries": int(p[3]), "note": p[4] if len(p) > 4 else ""}
    for a, lab in q:
        st.setdefault(a, {"state": "new", "rec": "", "tries": 0, "note": ""})
    return q, st


NODECOMP = set()   # no decompile even after asking Ghidra: not retried this run


def register(addrs):
    """Add registry rows for functions that lack one, from the decompile's return type (a 32-bit type whose every
    return sets only AL is registered u8, see rekit.judge.retwidth)."""
    reg = C.kdir / "registry.tsv"
    have = {l.split("\t")[0] for l in open(reg)}
    nav = C.nav
    # a function with no decompile yet was registered u32 by default: 762 rows said u32 where Ghidra says void
    # (2026-11-06 19:10), and a correct kernel that returns nothing failed every case on eax leftovers. Decompile first.
    need = [a for a in addrs if a not in have and a not in NODECOMP]
    sigs = {a: subprocess.run([nav, "show", a, "--raw"], capture_output=True, text=True).stdout for a in need}
    miss = [a for a in need if not re.search(r"FUN_0*" + a + r"\b", sigs[a])]
    if miss:
        subprocess.run([nav, "decomp", *miss], capture_output=True, text=True)
        sigs.update({a: subprocess.run([nav, "show", a, "--raw"], capture_output=True, text=True).stdout for a in miss})
    for a in need:
        sig = sigs[a]
        m = re.search(r"^(\w[\w ]*?)\s*(\*?)\s*FUN_0*" + a + r"\b", sig, re.M)
        if not m:
            log(f"registry: {a} has no decompile; not registered this run")
            NODECOMP.add(a)
            continue
        t = "pointer" if m and m.group(2) else (m.group(1).split()[-1] if m else "undefined4")
        ret = {"void": "void", "bool": "bool", "char": "u8", "byte": "u8", "undefined1": "u8", "float": "f32",
               "float10": "f32", "double": "f64", "short": "i32", "ushort": "u32", "undefined2": "u32"}.get(t, "u32")
        if ret == "u32":    # undefined4/uint/int may be a bool in AL with leftover upper bytes: check the epilogues
            from .retwidth import width
            from ..pe import for_target
            from .. import target as T
            ret = "u8" if width(for_target(C.target or T.load()), int(a, 16)) == "u8" else ret
        with open(reg, "a") as f:
            f.write(f"{a}\t{ret}\trs\t\n")
        log(f"registry: {a} {ret} (from '{t}')")


# Guard counters (GAPS, RECMISS, RECFAIL) survive restarts in KDIR/counters.tsv (KIND KEY COUNT): they lived in
# memory, so every ntw-stop/ntw-start reset them and "did not converge in 3 re-records" never fired across runs
# (20 gap functions had 4+ repair rounds, 2026-11-09 review). Written beside the status file on every save().


def counters_load():
    if CNT.exists():
        for l in open(CNT):
            p = l.split()
            if len(p) == 3 and not l.startswith("#") and p[0] in ("GAPS", "RECMISS", "RECFAIL"):
                globals()[p[0]][p[1]] = int(p[2])


def save(st):
    # write then rename: ntw_stop.sh may kill kloop at any moment, and a half-written status file loses state
    tmp = ST.with_suffix(".tmp")
    with open(tmp, "w") as f:
        f.write("# ADDR\tSTATE\tREC\tTRIES\tNOTE   (written by tools/kloop.py)\n")
        for a, s in sorted(st.items()):
            f.write(f"{a}\t{s['state']}\t{s['rec']}\t{s['tries']}\t{s['note']}\n")
    os.replace(tmp, ST)
    tmp = CNT.with_suffix(".tmp")
    with open(tmp, "w") as f:
        f.write("# KIND\tKEY\tCOUNT   (kloop guard counters, written by tools/kloop.py save())\n")
        for kind, c in (("GAPS", GAPS), ("RECMISS", RECMISS), ("RECFAIL", RECFAIL)):
            for k, n in sorted(c.items()):
                if n:
                    f.write(f"{kind}\t{k}\t{n}\n")
    os.replace(tmp, CNT)


def record(lab, v, addrs, sent=None):
    tag = f"{lab}{v}_{time.strftime('%m%d_%H%M%S')}"
    log(f"record {tag}: {' '.join(addrs)}")
    # rec_spec drops functions with no Ghidra decompile (fed callees are often untouched): decompile first
    subprocess.run([C.nav, "decomp", *addrs], cwd=C.root, capture_output=True, text=True)
    r = subprocess.run([str(C.tools / "rec_lab.sh"), tag, " ".join(addrs), "--cap", "1000", "--", *LABS[lab][v], "--tag", f"rec_{tag}"],
                       cwd=C.root, capture_output=True, text=True, env=dict(os.environ, REC_SENTINELS=str(sent or "")))
    log(f"record {tag}: exit {r.returncode}; " + " | ".join(l for l in r.stdout.splitlines() if "calls;" in l or "recorder" in l)[:300])
    if lab.startswith("chaos") and "lab exit 0" not in r.stdout:   # chaos_lab exit 3: loaded, battle never started
        (C.root / f"runs/rec/{tag}/ai_rec.bin").unlink(missing_ok=True)
    if not (C.root / f"runs/rec/{tag}/ai_rec.bin").exists():    # the lab never ran (game left up, crash): not a tried variant
        log(f"record {tag}: no recording; variant not counted")
        RECFAIL[lab] += 1
        return None
    RECFAIL[lab] = 0   # "failed to run twice" means twice in a row now that the count survives restarts
    # the raw call log (up to 3 GB) is decoded into cases/ by rec_lab.sh and never read again except its 8-byte
    # header (stale()): keep only the header (user 2026-11-10: the raw logs filled the C drive)
    raw = C.root / f"runs/rec/{tag}/ai_rec.bin"
    if (C.root / f"runs/rec/{tag}/cases").is_dir():
        with open(raw, "r+b") as f:
            f.truncate(8)
    return f"runs/rec/{tag}"


REC_VER = b"7"   # recorder format in use (hooks_rec.c NTWREC7: M ranges, 2026-11-06)


def stale(rec):
    """True when the function's newest recording came from an older recorder: older recordings lack ranges and some
    callees (E8 and tail-call fixes), so translating or judging on them wastes tokens."""
    b = C.root / rec.split(",")[-1] / "ai_rec.bin" if rec else None
    if not b or not b.exists():
        return False
    with open(b, "rb") as f:
        return f.read(8)[6:7] < REC_VER


CHECK_JOBS = 6   # was 10, then 4 after a 6 GB decode seized the PC (13:32); 6 with 16 agents (user, 14:09).  checks run side by side: each is its own cargo build, replays and ~30 s of mutants (~1 s each),
                 # ~1.5 cores each; 16 cores, and the game is held to ~1 core (12:14: 0.98 cores, 23% total CPU)


def par(fn, xs):
    """fn over xs, CHECK_JOBS at a time (each x is a different function: own build dir, own st entry)."""
    import concurrent.futures
    with concurrent.futures.ThreadPoolExecutor(CHECK_JOBS) as ex:
        for f in [ex.submit(fn, x) for x in xs]:
            try:
                f.result()
            except Exception as e:      # one bad check must not stop the others
                log(f"check error: {e!r}")


def kbuild(a):
    """Build one kernel alone (a broken kernel elsewhere cannot block it); returns the binary path or None."""
    r = subprocess.run([C.cargo, "build", "--release", "-q"], cwd=C.kdir / "rs",
                       env=dict(os.environ, KERNELS=a, CARGO_TARGET_DIR=f"/tmp/kt_{a}"), capture_output=True, text=True)
    return None if r.returncode else kbin(a)


def replay(a, rec, split):
    """rekit.judge.replay over a's recordings with its own kernel build; the rows the old replay.py --json gave."""
    try:
        with _env(REPLAY_LEAD="1", KBIN=kbin(a)):
            return C.replay(C.t(), a, C.dirs(rec), split=split, show=0)
    except MemoryError:
        return {"fn": a, "cases": 0, "pass": 0, "fail_kinds": {"too_big": 1}}
    except (Exception, SystemExit) as e:    # not registered, no cases, a crash: the old tool printed no JSON row
        return {"cases": 0, "pass": 0, "fail_kinds": {"replay_error": 1}, "stderr": str(e)[-300:]}


def translate_one(a, rec):
    """One Haiku translator for one function (rekit.waves, one task); returns its last output line."""
    out = waves.run_wave([f"ADDR={a} REC={rec}"], "haiku-translator", C.brief, jobs=1, timeout=1500, cmd=C.cmd)
    reply = out.splitlines()[0].split(" ", 2)[2]
    return "NO REPLY: timeout 1500 s" if reply == "TIMEOUT" else reply[:200]


def build_all():
    r = subprocess.run([C.cargo, "build", "--release", "-q"], cwd=C.kdir / "rs", capture_output=True, text=True)
    return r.returncode == 0, r.stderr[-400:]


def check(a, s):
    """Lead acceptance for one function after a translation."""
    if not (C.kdir / f"rs/src/k/k_{a}.rs").exists():
        s.update(state="dev_fail", note="no kernel written")
        return
    if not kbuild(a):
        s.update(state="dev_fail", note="does not compile")
        return
    dev = replay(a, s["rec"], "dev")
    allr = replay(a, s["rec"], "all")
    kinds = allr.get("fail_kinds") or {}
    # a function with 1-2 cases can have them all in the held split: no dev cases is not a failure when every case
    # passes (61b990, 711620, 7e0e30, 857a30 sat dev_fail "1/1 {}", 2026-11-06)
    if (dev["cases"] and dev["pass"] == dev["cases"]) or (not dev["cases"] and allr["cases"] and allr["pass"] == allr["cases"]):
        held = replay(a, s["rec"], "held")
        if held["pass"] == held["cases"]:
            # the mutation test (~90% of a passing check, never part of the verdict) runs afterwards at low priority
            # for accepted and partial functions (run(): mut), so checks keep up with 16 agents (2026-11-06)
            full = allr.get("blocks_run") == allr.get("blocks")
            s.update(state="accepted" if full else "partial", note=f"{allr['pass']}/{allr['cases']}; mutants pending; blocks {allr.get('blocks_run')}/{allr.get('blocks')}")
            return
        s.update(state="held_fail", note=f"held {held['pass']}/{held['cases']} {held.get('fail_kinds')}")
    elif "too_big" in kinds or "too_big" in (dev.get("fail_kinds") or {}):   # replay hit its memory cap
        s.update(state="stuck", note="cases too big to replay (replay.py REPLAY_MEM)")
        return
    else:
        s.update(state="dev_fail", note=f"{allr['pass']}/{allr['cases']} {kinds}")
    if "missing_input" in kinds or allr.get("unobserved_writes"):
        try:
            with _env(KBIN=kbin(a)):
                added = C.spec_repair(C.t(), a, C.dirs(s["rec"]))
        except (Exception, SystemExit) as e:
            log(f"spec repair {a}: {e!r}")
            added = []
        if added:
            s.update(state="gap", note=s["note"] + f"; spec +{len(added)} lines")
        elif "missing_input" in kinds and spec_newer(a, s["rec"]):
            s.update(state="gap", note=s["note"] + "; spec has lines the recording lacks")
        elif set(kinds) == {"missing_input"} and s["state"] == "dev_fail":
            # only missing data and nothing to add to the spec: a new translation cannot help (62 of 64 retries failed
            # again, 2026-11-06, ~28% of all translations). Park it for a recorder fix instead of spending tokens.
            s.update(state="stuck", note=s["note"] + "; data gap: spec repair found nothing to add")
        if s["state"] == "gap":
            GAPS[a] += 1
            if GAPS[a] > 3:   # 4f02a0/4f08b0 re-recorded for 35 rounds, +2 lines each time (2026-11-06)
                s.update(state="stuck", note=s["note"] + "; spec repair did not converge in 3 re-records")
    # a call the recording has no callee entry for (replay missed_call): the recorder or the spec lost it, so neither
    # spec repair nor a new translation can help. Parked for a recorder fix, not counted against Haiku (2026-11-09:
    # 102 of 171 "data gap" parks were these)
    if s["state"] == "dev_fail" and "missing_call" in kinds and set(kinds) <= {"missing_call", "missing_input"}:
        s.update(state="stuck", note=s["note"] + "; missing call: the recording lacks a callee the kernel makes (recorder/spec fault)")


def spec_lines(text, a):
    """The I/O/R lines of function a's F section in a spec."""
    out, on = set(), False
    for l in text.splitlines():
        if l.startswith("F "):
            on = l.split()[1].lstrip("0") == a
        elif on and l[:2] in ("I ", "O ", "R ", "M "):
            out.add(" ".join(l.split()[:2]))
    return out


def spec_newer(a, rec):
    """True when today's spec for a records paths its latest recording did not (a cap raised, repair lines that came
    after the recording): re-record rather than translate again."""
    last = C.root / rec.split(",")[-1] / "spec.txt"
    if not last.exists():
        return False
    try:
        now = C.spec(C.t(), [a], blocks=False, log=io.StringIO())
    except Exception:   # the old rec_spec.py run printed nothing
        now = ""
    return bool(spec_lines(now, a) - spec_lines(last.read_text(), a))


def feed(a):
    """Queue more functions: from the chaos coverage survey first, else callees of queued functions (kfeed below,
    in process; its printed lines are captured as the old subprocess output was)."""
    def kf(**kw):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            kfeed_run(argparse.Namespace(**{**dict(max=a.feed, depth=3, min_size=8, max_size=1500, dry=False,
                                                   chaos=False), **kw}))
        return buf.getvalue()
    out = None
    if (C.root / "re/coverage/chaos_reach.tsv").exists():   # seen running in a chaos battle: no guessing the lab
        out = kf(chaos=True)
        log("feed (chaos): " + (out.strip().splitlines() or ["no output"])[-1])
        if re.search(r"^0 of \d+ new, 0 never", out, re.M):
            out = None
    if out is None:
        out = kf(depth=6)
        log("feed: " + (out.strip().splitlines() or ["no output"])[-1])
        return not out.startswith("0 of")
    return True


def _reset():
    for c in (GAPS, RECFAIL, RECMISS, DEATHS, ENDS, FAULTS):
        c.clear()
    for d in (DIED, BLAME, FAULT_FNS, HITS, NODECOMP):
        d.clear()


def _use(cfg):
    global C, Q, ST, CNT, SENT_HITS
    C = cfg
    Q, ST = cfg.kdir / "queue.tsv", cfg.status
    CNT, SENT_HITS = cfg.kdir / "counters.tsv", cfg.kdir / "sentinel_hits.tsv"


def run(cfg, a):
    """Two threads (2026-11-06): the recorder runs game labs for new and repaired functions while the main thread
    translates (Haiku) and checks the recorded ones, so the game is not idle during translation waves. They never
    hold the same function: the recorder takes new/gap (and partial with --deepen), the main thread recorded/dev_fail/
    held_fail. One lock guards the state; it is held through each check, never through a game run or a wave.
    a: the parsed kloop arguments (rounds, jobs, only, deepen, sentinels, feed)."""
    _use(cfg)
    _reset()
    sleep = cfg.sleep
    only = set(a.only.split(",")) - {""}
    lock, done = threading.Lock(), threading.Event()
    q, st = load()
    counters_load()
    lab_of = dict(q)
    for r in (C.root / "runs/chaos").glob("rec_*/result.txt"):
        tally(r.parent.name[4:], r.read_text().startswith("game died"))
    if FAULTS:
        print("died battles per fault eip: " + ", ".join(f"{e} {n}" for e, n in FAULTS.most_common(12)), flush=True)
    hits_load()
    parked = [x for x in st if killer(x) and park_killer(st[x], x)]
    if parked:
        save(st)
        print(f"parked {len(parked)} battle killers: {' '.join(parked)}", flush=True)

    def reload():
        """Merge queue/status from disk (kfeed adds rows and resets moved ones) into st, keeping its dicts."""
        nonlocal q, lab_of
        q, disk = load()
        lab_of = dict(q)
        for k, v in disk.items():   # take only what kfeed does: new rows, and stuck ones it moved to a new lab
            if k not in st or (st[k]["state"] == "stuck" and v["state"] == "new"):
                st[k] = v

    def ours(x):
        return not only or x in only

    def more(x):   # a partial function with a lab variant not yet tried
        return a.deepen and st[x]["state"] == "partial" and len(variants_tried(lab_of[x], st[x]["rec"])) < len(LABS[lab_of[x]])

    def live():
        return [x for x, _ in q if ours(x) and (st[x]["state"] not in ("accepted", "partial", "stuck") or more(x))]

    reach = {}

    def regroup(xs):
        """Chaos functions run in several seeds; give each waiting one the seed that covers the most of them (greedy
        set cover over re/coverage/chaos_reach.tsv, skipping seeds that already missed it), so one battle records
        hundreds instead of one battle per seed for a handful (chaos3 held 2, chaos4 5, 2026-11-06)."""
        nonlocal q, lab_of
        if not reach:
            for l in open(C.root / "re/coverage/chaos_reach.tsv"):
                p = l.split()
                if len(p) >= 3:
                    reach.setdefault(p[0], {})[p[1]] = int(p[2])
        ok = lambda x, sd: f"lab chaos{sd} never" not in st[x]["note"]   # noqa: E731
        left, moved = {x for x in xs if lab_of[x].startswith("chaos") and x in reach}, 0
        while left:
            cnt = collections.Counter(sd for x in left for sd in reach[x] if ok(x, sd))
            if not cnt:
                break
            sd = cnt.most_common(1)[0][0]
            for x in [x for x in left if sd in reach[x] and ok(x, sd)]:
                left.discard(x)
                if lab_of[x] != f"chaos{sd}":
                    lab_of[x], moved = f"chaos{sd}", moved + 1
        if moved:
            q = [(x, lab_of[x]) for x, _ in q]
            Q.with_suffix(".tmp").write_text("# ADDR LAB: functions for tools/kloop.py, and the lab (kloop.py LABS) that reaches them\n"
                                             + "".join(f"{x} {lab}\n" for x, lab in q))
            os.replace(Q.with_suffix(".tmp"), Q)
            log(f"regroup: {moved} chaos functions moved to a shared seed")

    def recorder():
        fed_dry = False
        while not done.is_set():
            with lock:
                rc = C.kdir / "recheck.txt"     # failed functions to re-check on their recordings (a checker fix)
                if rc.exists():
                    back = [x for x in rc.read_text().split() if x in st and st[x]["state"] in ("stuck", "dev_fail", "held_fail")
                            and st[x]["rec"] and (C.kdir / f"rs/src/k/k_{x}.rs").exists()]
                    for x in back:
                        st[x].update(state="recorded", note="re-check after a checker fix; was: " + st[x]["note"][:150])
                    rc.unlink()
                    save(st)
                    log(f"re-checking {len(back)} failed functions on their recordings")
                rq = C.kdir / "requeue.txt"     # stuck functions to retry (a harness fix): one address per line
                if rq.exists():
                    back = [x for x in rq.read_text().split() if x in st and st[x]["state"] == "stuck"]
                    for x in back:
                        st[x].update(state="new", tries=0, rec="", note="requeued; was: " + st[x]["note"][:150])
                    for x in back:   # a requeue starts the function's guard counts afresh
                        GAPS[x] = RECMISS[x] = 0
                    rq.unlink()
                    save(st)
                    log(f"requeued {len(back)} stuck functions")
                # one battle takes ~7 min whether it records 3 functions or 400: keep a deep queue so each carries a
                # big batch (the threshold was 20: run 10 recorded 1-8 functions per battle, 2026-11-06)
                # count only what still needs a battle: functions waiting for Haiku do not fill one (a 229-function
                # wave left 1-6 per battle, 11:43-11:47). BACKLOG caps the translation queue.
                # gap re-records are throttled by EXTRA_BUDGET per battle, so only fresh functions count here: 413
                # waiting gaps blocked the feed and battles ran half full while Haiku sat idle (run 22, 14:44)
                if (sum(st[x]["state"] == "new" for x in live()) < LIVE and len(live()) < BACKLOG
                        and a.feed and not fed_dry):
                    save(st)
                    fed_dry = not feed(a)
                    reload()
                regroup([x for x in live() if st[x]["state"] in ("new", "gap")])
                jobs = {}
                for x in live():
                    lab, s = lab_of[x], st[x]
                    if s["state"] in ("new", "gap") or (not s["rec"] and s["state"] not in ("recorded", "dev_fail", "held_fail")):
                        jobs.setdefault((lab, 0), []).append((x, "fresh"))
                    elif s["state"] == "partial":
                        v = min(set(range(len(LABS[lab]))) - variants_tried(lab, s["rec"]))
                        jobs.setdefault((lab, v), []).append((x, "add"))
                if jobs:
                    register([x for xs in jobs.values() for x, _ in xs])
            if not jobs:
                if not any(st[x]["state"] in ("recorded", "dev_fail", "held_fail") for x in live()) and fed_dry:
                    log("recorder: nothing left to record")
                    done.set()
                sleep(30)
                continue
            (lab, v), xs = max(jobs.items(), key=lambda kv: len(kv[1]))   # biggest batch first, then look again
            # 339 functions in one battle froze the game (T+2 for 4+ min, 12:12): every armed function may trap
            # 200 times a second. UNVERIFIED best size; 61 ran at ~1x game speed
            # repair-heavy specs slow the game per trap (R paths re-read after every callee): 60 re-records with 3228
            # repair lines ran 0.12x (chaos10_1106_131658), 100 fresh ones with none 2.7x. Budget per battle, first
            # one always taken. UNVERIFIED budget.
            # Fill order: lightest first over the whole lab, so fresh functions (no repair lines) come before gaps.
            # Cutting to BATCH first took queue order, mostly heavy gaps, and the budget then left ~38 per battle
            # with 308 fresh waiting (chaos6, 15:30).
            xn = collections.Counter(l.split()[0].lower().lstrip("0") for l in open(C.kdir / "spec_extra.tsv")
                                     if l.strip() and not l.startswith("#")) if (C.kdir / "spec_extra.tsv").exists() else {}
            keep, w = [], 0
            sus = [x for x, _ in xs if suspect(x)]
            random.shuffle(sus)
            sus = set(sus[:SUSPECTS])
            for x, how in sorted(xs, key=lambda xh: xn.get(xh[0].lstrip("0"), 0)):
                if len(keep) >= BATCH:
                    break
                if suspect(x) and x not in sus:
                    continue
                if keep and w + xn.get(x.lstrip("0"), 0) > EXTRA_BUDGET:
                    continue
                keep.append((x, how))
                w += xn.get(x.lstrip("0"), 0)
            xs = list(keep)   # a copy: revisits are counted as len(xs) - len(keep)
            if lab.startswith("chaos"):     # revisits ride along: no Haiku tokens unless a new branch fails
                sd, have = lab[5:], {x for x, _ in xs}
                due = {x for x in HITS if x in st and st[x]["state"] == "partial" and sentinel_due(st[x], x, sd)}
                rv = sorted((x for x, _ in q if ours(x) and x not in have and st[x]["state"] in ("partial", "accepted")
                             and (x in due or (sd in reach.get(x, {}) and weak(st[x]) and not seed_tried(st[x], sd)))
                             and not killer(x)),
                            key=lambda x: (x not in due, not few(st[x]), st[x]["state"] != "partial"))
                # a sentinel hit here goes first, then accepted functions on few cases (~20 per seed; behind ~700
                # partial ones they would wait several battles), then partial ones
                room = max(REVISIT, BATCH - len(keep))   # refinement fills what fresh work leaves (user, 16:19)
                nsus = sum(suspect(x) for x, _ in keep)
                for x in rv:
                    if len(xs) - len(keep) >= room or w + xn.get(x.lstrip("0"), 0) > EXTRA_BUDGET:
                        continue
                    if suspect(x):
                        if nsus >= SUSPECTS:
                            continue
                        nsus += 1
                    xs.append((x, "add"))
                    w += xn.get(x.lstrip("0"), 0)
                if len(xs) > len(keep):
                    nd = sum(x in due for x, _ in xs[len(keep):])
                    log(f"revisit: {len(xs) - len(keep)} partial or weakly tested functions ride along on chaos{sd}"
                        + (f" ({nd} for sentinel hits)" if nd else ""))
            sent = None
            if a.sentinels:
                with lock:
                    parts = {x: s["rec"] for x, s in st.items() if s["state"] == "partial" and s["rec"]}
                sent = C.root / "runs/sentinels_next.txt"
                try:
                    se = C.sentinel
                    n = se.build({x: C.dirs(r) for x, r in parts.items()}, {x for x, _ in xs}, sent,
                                 se.unreachable(C.kdir / "unreachable.tsv"))
                    log(f"sentinels: {n} unrun blocks trapped")
                except Exception as e:   # sentinels are extra: a failure here must not stop the battle
                    log(f"sentinels: build failed {e!r}")
                    sent = None
            rec = record(lab, v, [x for x, _ in xs], sent)
            if rec and sent:
                try:
                    hs = C.sentinel.hits(C.root / rec)
                    with open(SENT_HITS, "a") as f:
                        for fn, b, ms in hs:
                            f.write(f"{fn}\t{b}\t{lab}\t{Path(rec).name}\t{ms}\n")
                            if lab.startswith("chaos"):
                                HITS.setdefault(fn, {})[lab[5:]] = "_".join(Path(rec).name.split("_")[-2:])
                    log(f"sentinels: {len(hs)} hits in {len({fn for fn, _, _ in hs})} functions")
                except Exception as e:
                    log(f"sentinels: hit read failed {e!r}")
            # a battle the game crashed out of (crash log 6549ac etc.) proves nothing about the functions it never
            # reached: they keep their state and ride again. 6 of 12 battles died 15:30-16:20 and ~150 functions
            # were parked "never reached" by crashes alone.
            res = C.root / f"runs/chaos/rec_{Path(rec).name}/result.txt" if rec else None
            died = bool(res and res.exists() and res.read_text().startswith("game died"))
            if died:
                e = fault(Path(rec).name)
                log(f"record {Path(rec).name}: game died; fault eip {e} (runs/rec/{Path(rec).name}/crash_log.txt)")
            with lock:
                if rec is None:
                    if RECFAIL[lab] >= 2:   # a setup that will not load or crashes: park its functions, move on
                        for x, _ in xs:
                            st[x].update(state="stuck", note=f"lab {lab} never reached it; lab {lab} failed to run twice")
                    save(st)
                    continue
                for x, how in xs:
                    s = st[x]
                    if (C.root / rec / "cases" / f"{x}.jsonl").exists():
                        s["rec"] = rec if how == "fresh" else s["rec"] + "," + rec
                        s["state"] = "recorded"
                    elif died:
                        pass
                    elif how == "fresh" and not s["rec"]:
                        s.update(state="stuck", note=f"lab {lab} never reached it" + (f"; {s['note']}" if "never reached" in s["note"] else ""))
                    elif s["state"] == "gap":   # a repair re-record that never called it: 4f08b0 looped 10 times
                        RECMISS[x] += 1
                        if RECMISS[x] >= 2:
                            s.update(state="stuck", note=s["note"] + f"; repair re-records in lab {lab} never reached it")
                    else:   # this variant never called it: keep the old cases, mark the variant tried with an empty dir
                        s["rec"] = s["rec"] + "," + rec if how == "add" else s["rec"]
                parked = [x for x in tally(Path(rec).name, died) if x in st and killer(x) and park_killer(st[x], x)]
                if died and (e := fault(Path(rec).name)) != "none" and FAULTS[e] > 1:
                    common = set.intersection(*FAULT_FNS[e])
                    log(f"fault {e} again: {FAULTS[e]} died battles; functions in all of them ({len(common)}): "
                        + " ".join(sorted(common)[:40]))
                if parked:
                    log(f"parked {len(parked)} battle killers: {' '.join(parked)}")
                save(st)

    rt = threading.Thread(target=recorder, daemon=True)
    rt.start()
    # Rolling translation (2026-11-06): a.jobs Haiku agents always busy, each function checked as soon as its agent
    # replies. Waves left slots idle while the slowest agent finished (166 functions took 30 min, ~20 at the wave's
    # own pace) and during the check phase. --rounds now caps translations started at rounds x 100.
    import concurrent.futures
    sem = threading.BoundedSemaphore(CHECK_JOBS)    # judges and re-checks share the CHECK_JOBS cores
    pool = concurrent.futures.ThreadPoolExecutor(32)   # agents in use: KDIR/kloop_jobs.txt if present, else --jobs
    rpool = concurrent.futures.ThreadPoolExecutor(CHECK_JOBS)   # re-checks run beside translation, never ahead of it
    inflight, checking, gated, started, last = {}, {}, set(), 0, ""
    haiku = set()    # functions with a Haiku agent running (inflight also holds those being checked)
    # Mutation scores (a note only, never a state change) for accepted and, since 2026-11-09, partial functions. A
    # priority queue so accepted ones go first: ~930 partial ones were pending at the change, hours of work at MUT_JOBS,
    # and a FIFO pool would park every newly accepted function behind them. Daemon threads: kloop's exit does not wait
    # for the backlog; whatever is still pending is queued again at the next start. A partial kernel's survivors include
    # every mutant in blocks no case ran (its note's "blocks a/b" shows how many), so its score is a lower bound; weak()
    # counts every partial function anyway, and a re-check over new cases resets the note to "mutants pending".
    import itertools, queue
    mq, mqueued, mseq = queue.PriorityQueue(), set(), itertools.count()

    def mut(x):
        rec = st[x]["rec"]
        try:
            with _env(REPLAY_LEAD="1"):
                r = C.mutate(C.t(), x, C.dirs(rec), max_n=40)
            first = f"{r['addr']}: {r['killed']}/{r['n']} mutants caught" + (
                f" ({r['broken']} did not compile)" if r["broken"] else "")
        except (Exception, SystemExit):
            first = "mutate: no output"
        with lock:
            if st[x]["state"] in ("accepted", "partial") and st[x]["rec"] == rec and "mutants pending" in st[x]["note"]:
                st[x]["note"] = st[x]["note"].replace("mutants pending", first)
                save(st)

    def mworker():
        while True:
            _, _, x = mq.get()
            mqueued.discard(x)   # before the run: a re-check during it queues the function again
            try:
                mut(x)
            except Exception as e:
                log(f"mutate error {x}: {e!r}")

    def after(x):
        s = st[x]
        if s["state"] in ("accepted", "partial") and "mutants pending" in s["note"] and x not in mqueued:
            mqueued.add(x)
            mq.put((s["state"] != "accepted", next(mseq), x))

    for x in list(st):
        after(x)     # left pending by a restart
    if mqueued:
        print(f"mutation scores pending: {sum(st[x]['state'] == 'accepted' for x in mqueued)} accepted, "
              f"{sum(st[x]['state'] == 'partial' for x in mqueued)} partial", flush=True)
    for _ in range(MUT_JOBS):
        threading.Thread(target=mworker, daemon=True).start()

    def recheck(x):
        with sem:
            check(x, st[x])
        log(f"{x}: {st[x]['state']} {st[x]['note']} (re-check)")
        with lock:
            save(st)
        after(x)

    def judge(x):
        st[x]["tries"] += 1
        with sem:
            check(x, st[x])
        if st[x]["state"] in ("dev_fail", "held_fail") and st[x]["tries"] >= MAX_TRIES:
            st[x]["state"] = "stuck"
        log(f"{x}: {st[x]['state']} {st[x]['note']} (translated)")
        with lock:
            save(st)
        after(x)

    def work(x, rec):
        try:
            log(f"reply {x}: {translate_one(x, rec)}")
        finally:
            haiku.discard(x)     # the agent slot frees here; its check runs on without holding one
        judge(x)

    while True:
        for d in (inflight, checking):
            for x in [x for x, f in d.items() if f.done()]:
                e = d.pop(x).exception()
                if e:
                    log(f"{'translate' if d is inflight else 'recheck'} error {x}: {e!r}")
        if done.is_set() and not rt.is_alive() and not inflight and not checking:
            break
        with lock:
            ready = [x for x in live() if st[x]["state"] in ("recorded", "dev_fail", "held_fail") and x not in inflight and x not in checking]
            old = [x for x in ready if stale(st[x]["rec"])]
            for x in old:       # re-record with the current recorder before any check or translation
                st[x].update(state="gap", note="old recording format; re-recording before translation; " + st[x]["note"][:120])
            if old:
                save(st)
                log(f"{len(old)} functions sent back for re-recording (recorded by an older recorder)")
            ready = [x for x in ready if x not in old]
        # the spec now asks for more than the recording has (default memory ranges from 13:01, repair lines): the
        # game has time to spare and Haiku does not, so re-record first. Each (function, recording) is asked once.
        newer = set()

        def gate(x, rec):
            if spec_newer(x, rec):
                newer.add(x)
            gated.add((x, rec))
        par(lambda xr: gate(*xr), [(x, st[x]["rec"]) for x in ready if (x, st[x]["rec"]) not in gated])
        if newer:
            with lock:
                for x in newer:
                    st[x].update(state="gap", note="spec gained lines; re-recording before translation; " + st[x]["note"][:120])
                save(st)
            log(f"{len(newer)} functions sent back for re-recording (spec gained memory ranges or repair lines)")
            ready = [x for x in ready if x not in newer]
        # kernels that already exist are checked against their (new) cases before anything is translated again
        rc = [x for x in ready if st[x]["state"] == "recorded" and (C.kdir / f"rs/src/k/k_{x}.rs").exists()]
        for x in rc:
            checking[x] = rpool.submit(recheck, x)
        with lock:
            todo = [x for x in ready if x not in checking and st[x]["state"] in ("recorded", "dev_fail", "held_fail")]
        cap = a.rounds * 100
        jf = C.kdir / "kloop_jobs.txt"     # change the agent count without a restart (read every loop)
        try:
            jobs = min(32, int(jf.read_text().split()[0])) if jf.exists() else a.jobs
        except (ValueError, IndexError):
            jobs = a.jobs
        todo = [x for x in todo if x not in inflight]
        go = todo[:max(0, jobs - len(haiku))] if started < cap else []
        for x in go:
            k = C.kdir / f"rs/src/k/k_{x}.rs"
            if st[x]["state"] == "held_fail" and k.exists():     # passes dev but not held: overfit, start fresh
                k.rename(f"/tmp/k_{x}_heldfail_{int(time.time())}.rs")
            haiku.add(x)
            inflight[x] = pool.submit(work, x, st[x]["rec"])
            started += 1
        msg = f"translating: {len(haiku)} agents, {len(inflight) - len(haiku)} checking, {len(todo) - len(go)} waiting"
        if msg != last:
            log(msg)
            last = msg
        if started >= cap and not inflight and not checking:
            break
        sleep(10)
    done.set()
    log("main: stopping; waiting for the recorder's current game run")
    rt.join()
    ok, err = build_all()
    log(f"full build {'ok' if ok else 'FAILED ' + err}")
    counts = collections.Counter(s["state"] for s in st.values())
    log("final: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))


# ---- kfeed ---------------------------------------------------------------------------------------------------------
# Grow the queue outward from what is already queued: a function's callees run when it runs, so they inherit its lab.
# Picks game functions (not library), not yet queued, of a size a scout can translate. Run it again later to take the
# next ring (the newly queued functions' callees). --chaos: queue from the coverage survey instead
# (re/coverage/chaos_reach.tsv): functions seen running in a chaos battle (known ones first, unread ones only under a
# known caller), smallest first, each with lab chaos<SEED> (the seed where it ran in most windows). A queued function
# stuck as "never reached" gets the best seed not yet tried for it and is reset to new.
LINE = re.compile(r"^\s*([0-9a-f]{8})\s+([KSDUL])\s+(\d+)")


def queued():
    out = {}
    for l in open(Q):
        f = l.split()
        if f and not l.startswith("#"):
            out[f[0].lower().lstrip("0")] = f[1] if len(f) > 1 else ""
    return out


def _index():
    if C.index:
        return C.index()
    from .. import nav, target as T
    return nav.Index(C.target or T.load())


def kfeed_chaos(a, q):
    ix = _index()
    reach = {}
    for l in open(C.root / "re/coverage/chaos_reach.tsv"):
        f = l.split()
        reach.setdefault(f[0], {})[f[1]] = reach.get(f[0], {}).get(f[1], 0) + int(f[2])
    st = {}
    stp = ST
    for l in open(stp):
        p = l.rstrip("\n").split("\t")
        if len(p) >= 4 and not l.startswith("#"):
            st[p[0]] = p
    new, moved = [], {}
    for c, seeds in reach.items():
        n = int(c, 16)
        if ix.mark(n) == "L" or n >= 0x1000000 or not a.min_size <= ix.size.get(n, 0) <= a.max_size:
            continue
        tried = set(re.findall(r"lab (\S+) never reached", st[c][4] if c in st and len(st[c]) > 4 else ""))
        left = sorted((s for s in seeds if f"chaos{s}" not in tried), key=lambda s: -seeds[s])
        if not left:
            continue
        # battle code first: K (in our notes) and S (scout read); unread ones only when a K/S function calls them
        # (the rest of what runs in a battle is mostly render, UI and sound: not worth Haiku tokens)
        rank = {"K": 0, "S": 1}.get(ix.mark(n), 2)
        if rank == 2 and not any(ix.mark(x) in ("K", "S") for x in ix.callers.get(n, [])):
            # a known function 2-6 calls up also counts, after the direct ones (304 of 1526 unread, 2026-11-06)
            seen_up, front = {n}, [n]
            for _ in range(6):
                front = [y for f in front for y in ix.callers.get(f, []) if y not in seen_up]
                seen_up.update(front)
            rank = 3
            if not any(ix.mark(y) in ("K", "S") for y in seen_up - {n}):
                # or it calls a known function that is not a widely shared helper (at most 100 callers: string assign
                # has 664, so calling it says nothing about battle code). +434, 2026-11-06
                if not any(ix.mark(y) in ("K", "S") and y < 0x1000000 and len(ix.callers.get(y, [])) <= 100
                           for y in ix.calls.get(n, [])):
                    continue
                rank = 4
        if c not in q:
            new.append((rank, ix.size.get(n, 0), c, f"chaos{left[0]}"))
        elif c in st and st[c][1] == "stuck" and "never reached" in st[c][4]:
            moved[c] = f"chaos{left[0]}"
    new.sort()
    picked = [(c, lab) for _, _, c, lab in new[:a.max]]
    for c, lab in picked:
        print(c, lab)
    print(f"{len(picked)} of {len(new)} new, {len(moved)} never-reached moved to another seed", "(dry run)" if a.dry else "added")
    if a.dry:
        return
    if moved:
        lines = [l if not l.split() or l.split()[0].lower().lstrip("0") not in moved
                 else f"{l.split()[0]} {moved[l.split()[0].lower().lstrip('0')]}\n" for l in open(Q)]
        Q.write_text("".join(lines))
        rows = [l if l.split("\t")[0] not in moved else "\t".join([l.split("\t")[0], "new", "", "0", l.rstrip("\n").split("\t")[4]]) + "\n"
                for l in open(stp)]
        stp.write_text("".join(rows))
    with open(Q, "a") as f:
        f.writelines(f"{c} {lab}\n" for c, lab in picked)


def kfeed_run(a):
    """kfeed over the Cfg in use (a: max, depth, min_size, max_size, dry, chaos)."""
    q = queued()
    if a.chaos:
        return kfeed_chaos(a, q)
    from .. import nav
    new, ix = {}, None
    for addr, lab in q.items():
        if not lab:
            continue
        if ix is None:
            ix = _index()
        tree = nav.tree(ix, int(addr, 16), a.depth)
        for l in tree.splitlines()[1:]:
            m = LINE.match(l)
            if not m:
                continue
            c, mark, size = m.group(1).lstrip("0"), m.group(2), int(m.group(3))
            # 0x1000000 and up is engine runtime (allocator 10d3140, init guards 126df40): kernels call it, not translate it
            if mark == "L" or int(c, 16) >= 0x1000000 or c in q or c in new or not a.min_size <= size <= a.max_size:
                continue
            new[c] = lab
    picked = list(new.items())[:a.max]
    for c, lab in picked:
        print(c, lab)
    print(f"{len(picked)} of {len(new)} candidates", "(dry run)" if a.dry else "added")
    if not a.dry and picked:
        with open(Q, "a") as f:
            f.writelines(f"{c} {lab}\n" for c, lab in picked)


# ---- CLI -----------------------------------------------------------------------------------------------------------
def cfg_from(a):
    """Cfg from --root/--kernels/--status/--tools, defaulting to the target's [data] paths."""
    from .. import target as T
    t = T.load(a.target)
    kdir = Path(a.kernels) if a.kernels else t.data_path("kernels_dir")
    root = Path(a.root) if a.root else (t.data_path("root") or kdir.parent)
    status = Path(a.status) if a.status else (t.data_path("kernels_status") or kdir / "status.tsv")
    return Cfg(root, kdir=kdir, status=status, tools=getattr(a, "tools", None), target=t)


def _paths(p):
    p.add_argument("--root", help="project the lab tools run in (default: target data root)")
    p.add_argument("--kernels", help="kernels folder: queue.tsv, registry.tsv, rs/ (default: target data kernels_dir)")
    p.add_argument("--status", help="status file (default: target data kernels_status)")


def add_cli(sub):
    def kloop(a):
        cfg = cfg_from(a)
        os.chdir(cfg.root)       # the lab commands in LABS are root-relative
        run(cfg, a)

    def kfeed(a):
        _use(cfg_from(a))
        kfeed_run(a)

    p = sub.add_parser("kloop", help="hands-off kernel loop: record, translate, judge, repair the spec, accept")
    p.add_argument("--rounds", type=int, default=4, help="translations started, in hundreds")
    p.add_argument("--jobs", type=int, default=8)
    p.add_argument("--only", default="")
    p.add_argument("--deepen", action="store_true", help="re-record partial functions under untried lab variants")
    p.add_argument("--sentinels", action="store_true", help="trap partial functions' unrun blocks in every battle (DLL v7f)")
    p.add_argument("--feed", type=int, default=0, help="when fewer than 20 are live, queue up to N more (kfeed)")
    p.add_argument("--tools", help="folder of rec_lab.sh (default ROOT/tools)")
    _paths(p)
    p.set_defaults(func=kloop)
    f = sub.add_parser("kfeed", help="grow the kernel queue from queued functions' callees or the chaos survey")
    f.add_argument("--max", type=int, default=100)
    f.add_argument("--depth", type=int, default=3)
    f.add_argument("--min-size", type=int, default=8)
    f.add_argument("--max-size", type=int, default=1500)
    f.add_argument("--dry", action="store_true")
    f.add_argument("--chaos", action="store_true", help="queue from the chaos coverage survey")
    _paths(f)
    f.set_defaults(func=kfeed)
