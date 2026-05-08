package utils;

import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.math.ec.ECCurve;  // needed for CURVE field type

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;

/**
 * ECCUtils — secp256k1 operations powered by BouncyCastle.
 *
 * Public API is identical to the hand-rolled version so every
 * other package (phase1–phase5, dos) compiles without changes.
 *
 * BouncyCastle dependency (add to classpath / pom.xml):
 *   groupId   : org.bouncycastle
 *   artifactId: bcprov-jdk18on   (or bcprov-jdk15on for older JDKs)
 *   version   : 1.78.1
 *
 * Domain-separation tags for the unified hash H():
 *   "REG" — registration DH masking          (H1)
 *   "PID" — pseudonym generation             (H2)
 *   "PSK" — partial private-key binding      (H3)
 *   "SIG" — message signing / verification   (H4)
 */
public class ECCUtils {

    // ── BouncyCastle secp256k1 setup ────────────────────────────

    /** Raw BouncyCastle curve parameters for secp256k1. */
    static final ECCurve CURVE;

    /** Generator point G (wrapped in our ECPoint). */
    public static final ECPoint G;

    /** Curve order N. */
    public static final BigInteger N;

    /** Field prime P. */
    public static final BigInteger P;

    /** Curve coefficient A (0 for secp256k1). */
    public static final BigInteger A;

    /** Curve coefficient B (7 for secp256k1). */
    public static final BigInteger B;

    static {
        // CustomNamedCurves uses the Bernstein-optimised endomorphism version
        // of secp256k1 registered in BouncyCastle — identical to the standard.
        X9ECParameters params = CustomNamedCurves.getByName("secp256k1");
        CURVE = params.getCurve();
        N     = params.getN();
        // BouncyCastle uses SecP256K1Curve (custom subclass), NOT ECCurve.Fp.
        // getField().getCharacteristic() works for any curve type.
        P     = CURVE.getField().getCharacteristic();
        A     = CURVE.getA().toBigInteger();
        B     = CURVE.getB().toBigInteger();
        // Wrap BC's generator into our ECPoint facade
        G     = new ECPoint(params.getG());
    }

    private static final SecureRandom RNG = new SecureRandom();

    // ── Point arithmetic (delegated to BouncyCastle) ─────────────

    /**
     * Point addition. Returns INFINITY when inputs cancel.
     * BouncyCastle handles all edge cases (infinity, doubling, etc.).
     */
    public static ECPoint pointAdd(ECPoint p1, ECPoint p2) {
        org.bouncycastle.math.ec.ECPoint result =
                p1.bcPoint.add(p2.bcPoint).normalize();
        return new ECPoint(result);
    }

    /**
     * Scalar multiplication: k · point.
     * Uses BouncyCastle's constant-time GLV scalar-multiplication for secp256k1.
     */
    public static ECPoint scalarMult(BigInteger k, ECPoint point) {
        BigInteger kMod = k.mod(N);
        org.bouncycastle.math.ec.ECPoint result =
                point.bcPoint.multiply(kMod).normalize();
        return new ECPoint(result);
    }

    /**
     * Modular inverse via Fermat's little theorem (kept for compatibility;
     * BouncyCastle uses this internally too).
     */
    public static BigInteger modInv(BigInteger a, BigInteger mod) {
        return a.modPow(mod.subtract(BigInteger.TWO), mod);
    }

    /** Generate a cryptographically-random scalar in [1, N). */
    public static BigInteger randomScalar() {
        BigInteger k;
        do {
            k = new BigInteger(N.bitLength(), RNG);
        } while (k.compareTo(BigInteger.ONE) < 0 || k.compareTo(N) >= 0);
        return k;
    }

    // ── Standard Hash Function H() with Domain Separation ────────
    //
    // A single SHA-256 call with a domain-separation prefix replaces
    // the earlier separate H1/H2/H3/H4 naming. The protocol semantics
    // are unchanged; only the implementation is unified here.

    private static BigInteger sha256ToInt(String domain, Object... args) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(domain.getBytes(StandardCharsets.UTF_8));
            for (Object a : args) {
                if      (a instanceof BigInteger) md.update(toBytes32((BigInteger) a));
                else if (a instanceof ECPoint)    md.update(((ECPoint) a).toBytes());
                else if (a instanceof byte[])     md.update((byte[]) a);
                else if (a instanceof String)     md.update(((String) a).getBytes(StandardCharsets.UTF_8));
                else if (a instanceof Long)       md.update(longToBytes((Long) a));
                else                              md.update(a.toString().getBytes(StandardCharsets.UTF_8));
            }
            return new BigInteger(1, md.digest()).mod(N);
        } catch (Exception e) {
            throw new RuntimeException("SHA-256 failed", e);
        }
    }

    /** H("REG", point)              — registration DH masking   (replaces H1) */
    public static BigInteger H1(ECPoint point) {
        return sha256ToInt("REG", point);
    }

    /** H("PID", alpha, Si, Ti)      — pseudonym generation      (replaces H2) */
    public static BigInteger H2(BigInteger alpha, ECPoint Si, long Ti) {
        return sha256ToInt("PID", alpha, Si, Ti);
    }

    /** H("PSK", PIDi, Ri, Ppub)     — partial key binding       (replaces H3) */
    public static BigInteger H3(BigInteger PIDi, ECPoint Ri, ECPoint Ppub) {
        return sha256ToInt("PSK", PIDi, Ri, Ppub);
    }

    /** H("SIG", PIDi, msg, pki, Wi, Ti) — signing/verification (replaces H4) */
    public static BigInteger H4(BigInteger PIDi, String message,
                                ECPoint pki, ECPoint Wi, long Ti) {
        return sha256ToInt("SIG", PIDi, message, pki, Wi, Ti);
    }

    /** SHA-256 hash of a plain identity string, reduced mod N. */
    public static BigInteger hashIdentity(String identity) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return new BigInteger(1,
                    md.digest(identity.getBytes(StandardCharsets.UTF_8))).mod(N);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    // ── Encoding helpers ─────────────────────────────────────────

    /** Encode a BigInteger as a fixed 32-byte big-endian array. */
    public static byte[] toBytes32(BigInteger n) {
        byte[] raw = n.toByteArray();
        byte[] out = new byte[32];
        if (raw.length >= 32) {
            System.arraycopy(raw, raw.length - 32, out, 0, 32);
        } else {
            System.arraycopy(raw, 0, out, 32 - raw.length, raw.length);
        }
        return out;
    }

    private static byte[] longToBytes(long v) {
        byte[] b = new byte[8];
        for (int i = 7; i >= 0; i--) {
            b[i] = (byte) (v & 0xFF);
            v >>= 8;
        }
        return b;
    }

    // ── Utility ──────────────────────────────────────────────────

    /** Current UNIX timestamp in whole seconds. */
    public static long currentTimestamp() {
        return System.currentTimeMillis() / 1000L;
    }

    /** First 14 hex chars of a BigInteger, for display. */
    public static String shortHex(BigInteger n) {
        String h = n.toString(16);
        return h.substring(0, Math.min(14, h.length())) + "…";
    }
}
