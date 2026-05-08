package phase2;

import phase1.TrustedAuthority;
import utils.ECCUtils;
import utils.ECPoint;
import java.math.BigInteger;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Phase 2 — REGISTRATION PHASE
 */
public class RegistrationPhase {

    // ── Vehicle ──────────────────────────────────────────────────
    public static class Vehicle {

        public final String     vehicleId;
        public final BigInteger IDi;

        private BigInteger si;
        public ECPoint     Si;
        public BigInteger  QIDi;
        public BigInteger  PIDi;
        public long        Ti_reg;
        public BigInteger  pski;
        public ECPoint     Ri;
        public BigInteger  ski;
        public ECPoint     pki;
        public boolean     registrationDone = false;
        public boolean     blacklisted      = false;

        public Vehicle(String vehicleId) {
            this.vehicleId = vehicleId;
            this.IDi       = ECCUtils.hashIdentity(vehicleId);
        }

        public RegistrationRequest prepareRegistration(ECPoint Ppub) {
            this.si   = ECCUtils.randomScalar();
            this.Si   = ECCUtils.scalarMult(si, ECCUtils.G);
            ECPoint dhKey = ECCUtils.scalarMult(si, Ppub);
            this.QIDi = IDi.xor(ECCUtils.H1(dhKey));
            return new RegistrationRequest(vehicleId, QIDi, Si);
        }

        public boolean receiveRegistrationResponse(RegistrationResponse resp) {
            this.PIDi   = resp.PIDi;
            this.Ti_reg = resp.Ti;
            this.pski   = resp.pski;
            this.Ri     = resp.Ri;

            ECPoint    Ppub = TrustedAuthority.getInstance().getPpub();
            BigInteger Xi   = ECCUtils.H3(PIDi, Ri, Ppub);
            ECPoint    lhs  = ECCUtils.scalarMult(pski, ECCUtils.G);
            ECPoint    rhs  = ECCUtils.pointAdd(Ri, ECCUtils.scalarMult(Xi, Ppub));

            if (!lhs.equals(rhs)) return false;
            this.registrationDone = true;
            return true;
        }

        public BigInteger getSi() { return si; }

        public String summary() {
            return String.format(
                "Vehicle{id=%s, PIDi=%s, registered=%b, hasKeys=%b}",
                vehicleId,
                PIDi != null ? PIDi.toString(16) : "null",
                registrationDone, ski != null
            );
        }
    }

    // ── Request / Response ───────────────────────────────────────
    public static class RegistrationRequest {
        public final String     vehicleId;
        public final BigInteger QIDi;
        public final ECPoint    Si;
        public RegistrationRequest(String v, BigInteger q, ECPoint s) {
            vehicleId = v; QIDi = q; Si = s;
        }
    }

    public static class RegistrationResponse {
        public final BigInteger PIDi;
        public final long       Ti;
        public final BigInteger pski;
        public final ECPoint    Ri;
        public RegistrationResponse(BigInteger p, long t, BigInteger ps, ECPoint r) {
            PIDi = p; Ti = t; pski = ps; Ri = r;
        }
    }

    // ── Registry ─────────────────────────────────────────────────
    private static final Map<String, RegistryRecord> registry = new ConcurrentHashMap<>();

    public static class RegistryRecord {
        public final String     vehicleId;
        public final BigInteger IDi;
        public final ECPoint    Si;
        public final BigInteger PIDi;
        public final long       Ti;
        public RegistryRecord(String vid, BigInteger id, ECPoint si, BigInteger pid, long ti) {
            vehicleId = vid; IDi = id; Si = si; PIDi = pid; Ti = ti;
        }
    }

    // ── TA Register ──────────────────────────────────────────────
    public static RegistrationResponse taRegisterVehicle(RegistrationRequest req) {
        TrustedAuthority ta = TrustedAuthority.getInstance();
        if (!ta.isInitialized())
            throw new IllegalStateException("TA not initialized. Run Phase 1 first.");

        ECPoint    alphaSi = ECCUtils.scalarMult(ta.getAlpha(), req.Si);
        BigInteger IDi     = req.QIDi.xor(ECCUtils.H1(alphaSi));
        BigInteger expected = ECCUtils.hashIdentity(req.vehicleId);
        if (!IDi.equals(expected))
            throw new SecurityException("Identity verification FAILED for: " + req.vehicleId);

        long       Ti   = ECCUtils.currentTimestamp();
        BigInteger PIDi = IDi.xor(ECCUtils.H2(ta.getAlpha(), req.Si, Ti));
        BigInteger ri   = ECCUtils.randomScalar();
        ECPoint    Ri   = ECCUtils.scalarMult(ri, ECCUtils.G);
        BigInteger Xi   = ECCUtils.H3(PIDi, Ri, ta.getPpub());
        BigInteger pski = ri.add(ta.getAlpha().multiply(Xi)).mod(ECCUtils.N);

        registry.put(PIDi.toString(16), new RegistryRecord(req.vehicleId, IDi, req.Si, PIDi, Ti));
        return new RegistrationResponse(PIDi, Ti, pski, Ri);
    }

    public static String taTraceIdentity(BigInteger PIDi, ECPoint Si, long Ti) {
        RegistryRecord rec = registry.get(PIDi.toString(16));
        if (rec != null) return rec.vehicleId;
        TrustedAuthority ta = TrustedAuthority.getInstance();
        BigInteger IDi = PIDi.xor(ECCUtils.H2(ta.getAlpha(), Si, Ti));
        return "Unknown(IDi=" + ECCUtils.shortHex(IDi) + ")";
    }

    public static Map<String, RegistryRecord> getRegistry() { return registry; }
    public static void clearRegistry() { registry.clear(); }
}
