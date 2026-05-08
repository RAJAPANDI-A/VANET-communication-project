package phase4;

import phase1.TrustedAuthority;
import phase2.RegistrationPhase;
import phase2.RegistrationPhase.RegistryRecord;
import phase3.KeySigningPhase.Signature;
import utils.ECCUtils;
import utils.ECPoint;

import java.math.BigInteger;
import java.util.*;

/**
 * Phase 4 — VERIFICATION PHASE (RSU)
 * ════════════════════════════════════
 *
 *  STEP 1 — Timestamp Check
 *      ΔTi = Ti* − Ti  within window?
 *      ✗ Expired  → TRACE (stale/replay — TA resolves identity where possible)
 *      ✓ Valid    → proceed to Step 2
 *
 *  STEP 2 — PID / ID Check
 *      Is PIDi registered in TA registry?
 *      ✗ NOT REGISTERED → TRACE  (invalid vehicle ID — marked UNKNOWN)
 *      ✓ REGISTERED     → proceed to Step 3
 *
 *  STEP 3 — Batch Signature Verification  Φ·P = W + Σ(pki·Yi)
 *      Divide & Conquer binary split until ALL malicious isolated
 *      ✗ FAILS → TRACE (TA finds real vehicle owner)
 *      ✓ PASSES → BROADCAST
 *
 *  STEP 4 — Decision
 *      TRACE     → all invalid signatures (with valid/invalid ID label)
 *      BROADCAST → valid signatures forwarded
 */
public class VerificationPhase {

    public static final long DEFAULT_TIMESTAMP_WINDOW = 120L;

    // ══════════════════════════════════════════════════════
    //  VerificationResult
    // ══════════════════════════════════════════════════════
    public static class VerificationResult {
        public final List<Signature>       validSignatures;
        public final List<Signature>       tracedSignatures;
        public final List<TraceRecord>     traceRecords;
        public final List<BroadcastRecord> broadcastRecords;
        public final boolean               allValid;
        public final String                decision;

        public VerificationResult(
                List<Signature>       valid,
                List<Signature>       traced,
                List<TraceRecord>     traceRecs,
                List<BroadcastRecord> broadcasts) {
            this.validSignatures   = valid;
            this.tracedSignatures  = traced;
            this.traceRecords      = traceRecs;
            this.broadcastRecords  = broadcasts;
            this.allValid          = traced.isEmpty();
            if      (allValid)              this.decision = "BROADCAST";
            else if (valid.isEmpty())       this.decision = "TRACE";
            else                            this.decision = "MIXED";
        }
    }

    // ── TraceRecord ───────────────────────────────────────
    public static class TraceRecord {
        public final String  pidHex;
        public final String  realVehicleId;    // vehicle ID, or "UNKNOWN(…)"
        public final String  corruptedMessage;
        public final String  reason;
        public final boolean isValidId;        // true = registered, false = unregistered/invalid

        public TraceRecord(String pid, String realId, String msg,
                           String reason, boolean isValidId) {
            this.pidHex           = pid;
            this.realVehicleId    = realId;
            this.corruptedMessage = msg;
            this.reason           = reason;
            this.isValidId        = isValidId;
        }

        @Override public String toString() {
            return String.format("TraceRecord{ PIDi=%s…, realId='%s', validId=%b, reason=%s }",
                pidHex.substring(0, Math.min(14, pidHex.length())),
                realVehicleId, isValidId, reason);
        }
    }

    // ── BroadcastRecord ───────────────────────────────────
    public static class BroadcastRecord {
        public final String pidHex;
        public final String message;
        public final long   timestamp;
        public BroadcastRecord(String pid, String msg, long ts) {
            this.pidHex = pid; this.message = msg; this.timestamp = ts;
        }
        @Override public String toString() {
            return String.format("BroadcastRecord{ PIDi=%s…, msg='%s' }",
                pidHex.substring(0, Math.min(14, pidHex.length())), message);
        }
    }

    // ══════════════════════════════════════════════════════
    //  MAIN — runVerification()
    // ══════════════════════════════════════════════════════
    public static VerificationResult runVerification(
            List<Signature> signatures, long timestampWindow) {

        System.out.println("\n" + "═".repeat(62));
        System.out.printf("[Phase 4] VERIFICATION — %d signatures in batch%n",
                signatures.size());
        System.out.println("═".repeat(62));

        List<Signature> traced = new ArrayList<>();
        List<Signature> valid  = new ArrayList<>();

        // ─────────────────────────────────────────────────
        //  STEP 1 — TIMESTAMP CHECK
        // ─────────────────────────────────────────────────
        System.out.println("\n  ── STEP 1: TIMESTAMP CHECK ──");
        System.out.printf("  Window: ΔT must be 0 ≤ ΔT ≤ %ds%n", timestampWindow);
        List<Signature> tsValid = new ArrayList<>();
        long now = ECCUtils.currentTimestamp();

        for (Signature s : signatures) {
            String pid   = s.PIDi.toString(16);
            long   delta = now - s.Ti;
            if (delta >= 0 && delta <= timestampWindow) {
                System.out.printf("  [✓] PIDi %s… ΔT=%ds → VALID%n",
                        pid.substring(0, Math.min(14, pid.length())), delta);
                tsValid.add(s);
            } else {
                System.out.printf("  [🔍] PIDi %s… ΔT=%ds → EXPIRED → TRACE%n",
                        pid.substring(0, Math.min(14, pid.length())), delta);
                traced.add(s);
            }
        }
        System.out.printf("  Result → Timestamp valid: %d  |  Expired (traced): %d%n",
                tsValid.size(), traced.size());

        // ─────────────────────────────────────────────────
        //  STEP 2 — PID CHECK
        //  Unregistered → TRACE (invalid ID)
        // ─────────────────────────────────────────────────
        System.out.println("\n  ── STEP 2: PID CHECK (TA Registry) ──");
        Map<String, RegistryRecord> registry = RegistrationPhase.getRegistry();
        System.out.printf("  Registry size: %d registered vehicles%n", registry.size());

        List<Signature> pidValid = new ArrayList<>();
        for (Signature s : tsValid) {
            String pid = s.PIDi.toString(16);
            if (registry.containsKey(pid)) {
                System.out.printf("  [✓] PIDi %s… → REGISTERED → proceed%n",
                        pid.substring(0, Math.min(14, pid.length())));
                pidValid.add(s);
            } else {
                System.out.printf("  [🔍] PIDi %s… → NOT IN REGISTRY → TRACE (invalid vehicle ID)%n",
                        pid.substring(0, Math.min(14, pid.length())));
                traced.add(s);
            }
        }
        System.out.printf("  Result → PID valid: %d  |  Invalid ID (traced): %d%n",
                pidValid.size(),
                traced.size() - (signatures.size() - tsValid.size()));

        // ─────────────────────────────────────────────────
        //  STEP 3 — BATCH SIGNATURE VERIFICATION
        // ─────────────────────────────────────────────────
        System.out.println("\n  ── STEP 3: BATCH SIGNATURE VERIFICATION ──");
        System.out.println("  Equation: Φ·P = W + Σ(pki·Yi)");
        System.out.println("  Method: Divide & Conquer binary split");

        if (!pidValid.isEmpty()) {
            boolean batchOk = checkBatchEquation(pidValid);
            if (batchOk) {
                System.out.printf("  [✓] Batch equation holds — all %d signatures valid%n",
                        pidValid.size());
                valid.addAll(pidValid);
            } else {
                System.out.println("  [!] Batch equation FAILED — malicious signature(s) detected");
                System.out.println("  [→] Starting Divide & Conquer isolation…");
                System.out.println("  " + "─".repeat(58));
                List<Signature> found = divideAndConquer(pidValid, 0);
                System.out.println("  " + "─".repeat(58));
                List<Signature> batchValid = new ArrayList<>(pidValid);
                batchValid.removeAll(found);
                valid.addAll(batchValid);
                traced.addAll(found);
                System.out.printf("  [✓] Isolation complete → Valid: %d  Malicious: %d%n",
                        batchValid.size(), found.size());
                for (Signature s : found) {
                    System.out.printf("  [🟠] CORRUPTED MSG: PIDi=%s… msg='%s'%n",
                            s.PIDi.toString(16).substring(0, Math.min(14,
                            s.PIDi.toString(16).length())), s.message);
                }
            }
        }

        // ─────────────────────────────────────────────────
        //  STEP 4 — DECISION
        // ─────────────────────────────────────────────────
        System.out.println("\n  ── STEP 4: DECISION ──");

        List<TraceRecord>     traceRecords     = new ArrayList<>();
        List<BroadcastRecord> broadcastRecords = new ArrayList<>();

        // TRACE — all malicious (valid or invalid ID)
        if (!traced.isEmpty()) {
            System.out.printf("  [🔍 TRACE] %d signature(s) — TA tracing vehicle identities%n",
                    traced.size());
            traceRecords = traceIdentities(traced);
        }

        // BROADCAST — valid
        if (!valid.isEmpty()) {
            System.out.printf("  [📡 BROADCAST] %d valid message(s) forwarded%n", valid.size());
            long broadcastTs = ECCUtils.currentTimestamp();
            for (Signature s : valid) {
                broadcastRecords.add(new BroadcastRecord(
                        s.PIDi.toString(16), s.message, broadcastTs));
                System.out.printf("  [📡] '%s'%n", s.message);
            }
        }

        VerificationResult result = new VerificationResult(
                valid, traced, traceRecords, broadcastRecords);

        System.out.println("\n" + "═".repeat(62));
        System.out.printf("  FINAL DECISION : %s%n", result.decision);
        System.out.printf("  ✓ Valid         : %d → BROADCAST%n",  valid.size());
        System.out.printf("  🔍 Traced       : %d → TRACE%n",      traced.size());
        System.out.println("═".repeat(62));

        return result;
    }

    // ══════════════════════════════════════════════════════
    //  DIVIDE & CONQUER
    // ══════════════════════════════════════════════════════
    private static List<Signature> divideAndConquer(
            List<Signature> batch, int depth) {

        String indent = "  " + "  ".repeat(depth);

        if (batch.size() == 1) {
            Signature  s   = batch.get(0);
            BigInteger Yi  = ECCUtils.H4(s.PIDi, s.message, s.pki, s.Wi, s.Ti);
            ECPoint    lhs = ECCUtils.scalarMult(s.Phi_i, ECCUtils.G);
            ECPoint    rhs = ECCUtils.pointAdd(s.Wi, ECCUtils.scalarMult(Yi, s.pki));
            boolean    ok  = lhs.equals(rhs);
            System.out.printf("%s[Base] PIDi=%s… → %s%n",
                    indent,
                    s.PIDi.toString(16).substring(0, Math.min(14, s.PIDi.toString(16).length())),
                    ok ? "✓ VALID" : "✗ MALICIOUS");
            return ok ? Collections.emptyList() : new ArrayList<>(batch);
        }

        int mid = batch.size() / 2;
        List<Signature> Bleft  = new ArrayList<>(batch.subList(0, mid));
        List<Signature> Bright = new ArrayList<>(batch.subList(mid, batch.size()));

        System.out.printf("%s[Split depth=%d] B(%d) → Bleft(%d) + Bright(%d)%n",
                indent, depth, batch.size(), Bleft.size(), Bright.size());

        List<Signature> malicious = new ArrayList<>();

        boolean leftOk = checkBatchEquation(Bleft);
        System.out.printf("%s  Bleft  equation → %s%n", indent, leftOk  ? "✓ VALID" : "✗ FAIL → recurse");
        if (!leftOk)  malicious.addAll(divideAndConquer(Bleft,  depth + 1));

        boolean rightOk = checkBatchEquation(Bright);
        System.out.printf("%s  Bright equation → %s%n", indent, rightOk ? "✓ VALID" : "✗ FAIL → recurse");
        if (!rightOk) malicious.addAll(divideAndConquer(Bright, depth + 1));

        return malicious;
    }

    // ══════════════════════════════════════════════════════
    //  BATCH EQUATION — Φ·P = W + Σ(pki·Yi)
    // ══════════════════════════════════════════════════════
    private static boolean checkBatchEquation(List<Signature> sigs) {
        if (sigs.isEmpty()) return true;
        BigInteger Phi_sum = BigInteger.ZERO;
        ECPoint    W_sum   = ECPoint.INFINITY;
        ECPoint    rhs     = ECPoint.INFINITY;
        for (Signature s : sigs) {
            Phi_sum = Phi_sum.add(s.Phi_i).mod(ECCUtils.N);
            W_sum   = ECCUtils.pointAdd(W_sum, s.Wi);
            BigInteger Yi = ECCUtils.H4(s.PIDi, s.message, s.pki, s.Wi, s.Ti);
            rhs = ECCUtils.pointAdd(rhs, ECCUtils.scalarMult(Yi, s.pki));
        }
        ECPoint lhs      = ECCUtils.scalarMult(Phi_sum, ECCUtils.G);
        ECPoint finalRhs = ECCUtils.pointAdd(W_sum, rhs);
        return lhs.equals(finalRhs);
    }

    // ══════════════════════════════════════════════════════
    //  TRACE IDENTITIES
    //  isValidId = true  → in registry (corrupted message)
    //  isValidId = false → not in registry (invalid/unknown vehicle)
    // ══════════════════════════════════════════════════════
    private static List<TraceRecord> traceIdentities(List<Signature> traced) {
        System.out.println("\n  [TRACE] TA tracing all malicious vehicle IDs…");
        List<TraceRecord> records  = new ArrayList<>();
        Map<String, RegistryRecord> registry = RegistrationPhase.getRegistry();
        TrustedAuthority ta = TrustedAuthority.getInstance();

        for (Signature s : traced) {
            String pid = s.PIDi.toString(16);
            RegistryRecord rec = registry.get(pid);
            boolean isValidId;
            String  realId;

            if (rec != null) {
                realId    = rec.vehicleId;
                isValidId = true;
                System.out.printf(
                    "  [🔍] PIDi %s… → '%s' (VALID ID — message corrupted in transit)%n",
                    pid.substring(0, Math.min(14, pid.length())), realId);
            } else {
                realId    = "UNKNOWN(IDi=" + s.PIDi
                                .xor(ECCUtils.H2(ta.getAlpha(), s.pki, s.Ti))
                                .toString(16).substring(0, 10) + "…)";
                isValidId = false;
                System.out.printf(
                    "  [🔍] PIDi %s… → %s (INVALID ID — not in registry)%n",
                    pid.substring(0, Math.min(14, pid.length())), realId);
            }

            records.add(new TraceRecord(pid, realId, s.message,
                isValidId ? "CORRUPTED_IN_TRANSIT" : "INVALID_VEHICLE_ID", isValidId));
        }
        return records;
    }

    // ══════════════════════════════════════════════════════
    //  CORRUPTED MESSAGE injector
    // ══════════════════════════════════════════════════════
    private static final String[] CORRUPTED_MESSAGES = {
        "Sp##d lim!t 6@km/h — sch**l zo%e ah&ad",
        "Ro$d w*rk on h!ghway — ex%ect del@ys",
        "Acc!dent at Junct!on 7 — sl## d0wn",
        "Em#rg#ncy v#h!cl# @ppr0@ch!ng fr0m b#h!nd",
        "Tr@ff!c cl#@r#d — n0rm@l sp##d r#sum#d",
        "Sl!pp#ry r0@d @h#@d — r#duc# sp##d n0w",
        "P#d#str!@n cr0ss!ng @ct!v# — pl#@s# st0p",
        "F0g w@rn!ng — l0w v!s!b!l!ty @h#@d"
    };
    private static int corruptMsgIndex = 0;

    public static Signature corruptMessage(Signature original) {
        String corruptedMsg = CORRUPTED_MESSAGES[corruptMsgIndex % CORRUPTED_MESSAGES.length];
        corruptMsgIndex++;

        Signature corrupted = new Signature(
            original.Wi,
            original.Phi_i,
            original.PIDi,
            original.pki,
            corruptedMsg,
            original.Ti
        );
        corrupted.forged     = true;
        corrupted.attackType = "CORRUPTED_MESSAGE";
        System.out.printf("  [INJECT] Corrupted msg — PIDi=%s… → '%s'%n",
                original.PIDi.toString(16).substring(0, Math.min(14,
                original.PIDi.toString(16).length())), corruptedMsg);
        return corrupted;
    }

    // ══════════════════════════════════════════════════════
    //  STATS
    // ══════════════════════════════════════════════════════
    public static class VerificationStats {
        public int totalRuns      = 0;
        public int totalValid     = 0;
        public int totalTraced    = 0;
        public int totalBroadcast = 0;

        public void update(VerificationResult r) {
            totalRuns++;
            totalValid     += r.validSignatures.size();
            totalTraced    += r.tracedSignatures.size();
            totalBroadcast += r.broadcastRecords.size();
        }

        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("total_runs",      totalRuns);
            m.put("total_valid",     totalValid);
            m.put("total_traced",    totalTraced);
            m.put("total_broadcast", totalBroadcast);
            return m;
        }
    }
}
