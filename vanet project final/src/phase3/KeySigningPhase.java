package phase3;

import phase2.RegistrationPhase.Vehicle;
import phase1.TrustedAuthority;
import utils.ECCUtils;
import utils.ECPoint;
import java.math.BigInteger;
import java.util.List;

/**
 * Phase 3 — KEY GENERATION & MESSAGE SIGNING PHASE
 */
public class KeySigningPhase {

    // ── Key Generation ────────────────────────────────────────────
    public static boolean keyGeneration(Vehicle v) {
        if (!v.registrationDone)
            throw new IllegalStateException("Vehicle " + v.vehicleId + " not registered.");

        ECPoint    Ppub = TrustedAuthority.getInstance().getPpub();
        BigInteger Xi   = ECCUtils.H3(v.PIDi, v.Ri, Ppub);
        ECPoint    lhs  = ECCUtils.scalarMult(v.pski, ECCUtils.G);
        ECPoint    rhs  = ECCUtils.pointAdd(v.Ri, ECCUtils.scalarMult(Xi, Ppub));
        if (!lhs.equals(rhs)) return false;

        v.ski = v.getSi().add(v.pski).mod(ECCUtils.N);
        v.pki = ECCUtils.pointAdd(v.Si, ECCUtils.scalarMult(v.pski, ECCUtils.G));
        return true;
    }

    // ── Signature ─────────────────────────────────────────────────
    public static class Signature {
        public final ECPoint    Wi;
        public final BigInteger Phi_i;
        public final BigInteger PIDi;
        public       ECPoint    pki;
        public final String     message;
        public final long       Ti;
        public boolean          forged     = false;
        public String           attackType = "NONE";

        public Signature(ECPoint Wi, BigInteger Phi_i, BigInteger PIDi,
                         ECPoint pki, String message, long Ti) {
            this.Wi = Wi; this.Phi_i = Phi_i; this.PIDi = PIDi;
            this.pki = pki; this.message = message; this.Ti = Ti;
        }
    }

    // ── Sign ──────────────────────────────────────────────────────
    public static Signature sign(Vehicle v, String message) {
        if (v.ski == null || v.pki == null)
            throw new IllegalStateException(v.vehicleId + " keys not generated.");

        BigInteger wi  = ECCUtils.randomScalar();
        ECPoint    Wi  = ECCUtils.scalarMult(wi, ECCUtils.G);
        long       Ti  = ECCUtils.currentTimestamp();
        BigInteger Yi  = ECCUtils.H4(v.PIDi, message, v.pki, Wi, Ti);
        BigInteger Phi = wi.add(v.ski.multiply(Yi)).mod(ECCUtils.N);
        return new Signature(Wi, Phi, v.PIDi, v.pki, message, Ti);
    }

    // ── Aggregate Signature ───────────────────────────────────────
    public static class AggregateSignature {
        public ECPoint    W;
        public BigInteger Phi;
        public final List<Signature> individual;

        public AggregateSignature(List<Signature> sigs) { this.individual = sigs; }

        public AggregateSignature aggregate() {
            ECPoint    W_acc   = ECPoint.INFINITY;
            BigInteger Phi_acc = BigInteger.ZERO;
            for (Signature s : individual) {
                W_acc   = ECCUtils.pointAdd(W_acc, s.Wi);
                Phi_acc = Phi_acc.add(s.Phi_i).mod(ECCUtils.N);
            }
            this.W   = W_acc;
            this.Phi = Phi_acc;
            return this;
        }
    }
}
