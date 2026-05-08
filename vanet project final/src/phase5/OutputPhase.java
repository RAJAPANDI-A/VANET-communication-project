package phase5;

import phase3.KeySigningPhase.Signature;
import phase2.RegistrationPhase;
import phase1.TrustedAuthority;
import utils.ECCUtils;
import java.util.*;

/**
 * Phase 5 — OUTPUT PHASE
 * ══════════════════════
 * 1. Broadcast Signature  — Forward verified messages to nearby vehicles / RSU
 * 2. Trace Malicious      — RSU reports PIDi to TA; TA retrieves real identity
 * 3. Evaluation Metrics   — Computation cost & Authentication latency
 */
public class OutputPhase {

    // ═════════════════════════════════════════════
    //  Output 1: Broadcast Manager
    // ═════════════════════════════════════════════
    public static class BroadcastManager {

        private final List<BroadcastEvent> log = new ArrayList<>();

        public List<BroadcastEvent> broadcast(List<Signature> sigs, String verifiedBy) {
            List<BroadcastEvent> events = new ArrayList<>();
            long now = ECCUtils.currentTimestamp();
            System.out.printf("%n[Phase 5] BROADCASTING %d verified messages via %s%n",
                    sigs.size(), verifiedBy);
            for (Signature s : sigs) {
                BroadcastEvent ev = new BroadcastEvent(
                    now, ECCUtils.shortHex(s.PIDi), s.message, verifiedBy
                );
                log.add(ev);
                events.add(ev);
                System.out.printf("  → '%s' sent to nearby entities%n", s.message);
            }
            return events;
        }

        public List<BroadcastEvent> getLog() { return log; }
    }

    public static class BroadcastEvent {
        public final long   timestamp;
        public final String fromPID;
        public final String message;
        public final String verifiedBy;

        public BroadcastEvent(long ts, String pid, String msg, String by) {
            this.timestamp  = ts;
            this.fromPID    = pid;
            this.message    = msg;
            this.verifiedBy = by;
        }

        @Override
        public String toString() {
            return String.format("BroadcastEvent{pid=%s, msg='%s', by=%s}", fromPID, message, verifiedBy);
        }
    }

    // ═════════════════════════════════════════════
    //  Output 2: Malicious Tracer
    // ═════════════════════════════════════════════
    public static class MaliciousTracer {

        private final List<TraceRecord> records = new ArrayList<>();

        public List<TraceRecord> trace(List<Signature> maliciousSigs) {
            System.out.printf("%n[Phase 5] TRACING %d malicious vehicle(s)…%n", maliciousSigs.size());
            for (Signature s : maliciousSigs) {
                String pidHex = s.PIDi.toString(16);
                RegistrationPhase.RegistryRecord reg =
                    RegistrationPhase.getRegistry().get(pidHex);

                String realId = (reg != null) ? reg.vehicleId
                        : "Unknown(IDi=" + ECCUtils.shortHex(s.PIDi) + ")";

                TraceRecord rec = new TraceRecord(pidHex, realId, s.message,
                        ECCUtils.currentTimestamp());
                records.add(rec);
                System.out.printf("  [🔍] PIDi %s… → Real ID: '%s' — reported to authority%n",
                        pidHex.substring(0, Math.min(14, pidHex.length())), realId);
            }
            return records;
        }

        public List<TraceRecord> getRecords() { return records; }
    }

    public static class TraceRecord {
        public final String pidHex;
        public final String realId;
        public final String message;
        public final long   tracedAt;

        public TraceRecord(String pid, String realId, String msg, long ts) {
            this.pidHex   = pid;
            this.realId   = realId;
            this.message  = msg;
            this.tracedAt = ts;
        }

        @Override
        public String toString() {
            return String.format("TraceRecord{pid=%s…, realId=%s, msg='%s'}",
                    pidHex.substring(0, Math.min(14, pidHex.length())), realId, message);
        }
    }

    // ═════════════════════════════════════════════
    //  Output 3: Evaluation Metrics
    // ═════════════════════════════════════════════
    public static class MetricsCollector {

        // Estimated operation times (ms) on typical embedded hardware
        private static final double T_pm = 0.97;    // Scalar multiplication
        private static final double T_pa = 0.023;   // Point addition
        private static final double T_ph = 0.013;   // Hash to Zq

        // Communication sizes
        private static final int G_BYTES  = 64;     // |G|
        private static final int Zq_BYTES = 32;     // |Zq|
        private static final int T_BYTES  = 4;      // |T|

        public double singleSignCost()   { return 2*T_pm + 2*T_ph; }
        public double singleVerifyCost() { return 2*T_pm + T_pa + T_ph; }
        public double aggVerifyCost(int n) { return (n+1)*T_pm + n*T_pa + n*T_ph; }

        public int singleTxBytes() { return 3*G_BYTES + Zq_BYTES + 2*T_BYTES; }
        public int aggTxBytes(int n){ return 200 + 32*n; }

        public void printReport(int n) {
            System.out.printf("%n[Phase 5] ── EVALUATION METRICS (n=%d messages) ──%n", n);
            System.out.printf("  Sign latency       : %.4f ms%n", singleSignCost());
            System.out.printf("  Verify latency     : %.4f ms%n", singleVerifyCost());
            System.out.printf("  AggVerify latency  : %.4f ms%n", aggVerifyCost(n));
            System.out.printf("  Single Tx size     : %d bytes%n", singleTxBytes());
            System.out.printf("  Aggregate Tx size  : %d bytes%n", aggTxBytes(n));
            System.out.println("\n  ── Comparison with Related Schemes ──");
            System.out.printf("  %-25s | AggVerify: %6.3f ms | AggTx: %d bytes%n",
                    "[22] Ali et al.",
                    (n+1)*T_pm + (3*n+1)*T_pa + 2*n*T_ph, 328*n);
            System.out.printf("  %-25s | AggVerify: %6.3f ms | AggTx: %d bytes%n",
                    "[27] Chen et al.",
                    (2*n+1)*T_pm + (2*n+1)*T_pa + 2*n*T_ph, 264*n);
            System.out.printf("  %-25s | AggVerify: %6.3f ms | AggTx: %d bytes%n",
                    "[28] Yu et al.",
                    (2*n+1)*T_pm + (2*n+1)*T_pa + 2*n*T_ph, 200+64*n);
            System.out.printf("  %-25s | AggVerify: %6.3f ms | AggTx: %d bytes ← Ours%n",
                    "ECPP-CLAS (Ours)", aggVerifyCost(n), aggTxBytes(n));
        }

        public Map<String, Object> toMap(int n) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("n",                    n);
            m.put("sign_ms",              singleSignCost());
            m.put("verify_ms",            singleVerifyCost());
            m.put("agg_verify_ms",        aggVerifyCost(n));
            m.put("single_tx_bytes",      singleTxBytes());
            m.put("agg_tx_bytes",         aggTxBytes(n));
            return m;
        }
    }

    // ── CLI entry point ─────────────────────────────────────────
    public static void main(String[] args) {
        MetricsCollector mc = new MetricsCollector();
        mc.printReport(10);
        System.out.println("\n[Phase 5] COMPLETE ✓");
    }
}
