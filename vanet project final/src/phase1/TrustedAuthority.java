package phase1;

import utils.ECCUtils;
import utils.ECPoint;
import java.math.BigInteger;

/**
 * Phase 1 — INITIALIZATION PHASE (Trusted Authority)
 * Steps:
 *  1. Select elliptic curve parameters (G, q, P)
 *  2. Choose master private key: α ∈ Zq*
 *  3. Compute Public Key: Ppub = α·P
 *  4. Define hash function H() with domain separation
 *  5. Publish system parameters
 */
public class TrustedAuthority {

    private BigInteger alpha;
    private ECPoint    Ppub;
    private SystemParams params;
    private boolean initialized = false;

    private static TrustedAuthority instance = new TrustedAuthority();
    public static TrustedAuthority getInstance() { return instance; }
    public static void resetInstance() { instance = new TrustedAuthority(); }
    private TrustedAuthority() {}

    public SystemParams setup() {
        this.alpha = ECCUtils.randomScalar();
        this.Ppub  = ECCUtils.scalarMult(alpha, ECCUtils.G);
        this.params = new SystemParams(Ppub);
        this.initialized = true;

        // ── Clean terminal output ──
        System.out.println("\n══════════════════════════════════════════");
        System.out.println("  PHASE 1 — INITIALIZATION");
        System.out.println("══════════════════════════════════════════");
        System.out.println("  Curve   : secp256k1");
        System.out.println("  Hash    : H(domain, inputs) = SHA-256(domain || inputs) mod q");
        System.out.println();
        System.out.println("  α (master private key) : " + alpha.toString(16));
        System.out.println("  Ppub = α·G             : (" + Ppub.x.toString(16)
                                                    + ",\n                           " + Ppub.y.toString(16) + ")");
        System.out.println("══════════════════════════════════════════");
        return this.params;
    }

    public BigInteger getAlpha() {
        if (!initialized) throw new IllegalStateException("TA not initialized. Call setup() first.");
        return alpha;
    }
    public ECPoint   getPpub()  {
        if (!initialized) throw new IllegalStateException("TA not initialized.");
        return Ppub;
    }
    public SystemParams getParams()  { return params; }
    public boolean isInitialized()   { return initialized; }

    public String summary() {
        if (!initialized) return "{ status: NOT_INITIALIZED }";
        return String.format(
            "{ status: initialized, curve: secp256k1, alpha: %s, Ppub_x: %s, Ppub_y: %s }",
            alpha.toString(16),
            Ppub.x.toString(16),
            Ppub.y.toString(16)
        );
    }

    public static class SystemParams {
        public final ECPoint    Ppub;
        public final String     curve = "secp256k1";
        public final BigInteger q     = ECCUtils.N;
        public SystemParams(ECPoint Ppub) { this.Ppub = Ppub; }
    }
}
