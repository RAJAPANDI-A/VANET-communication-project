package utils;

import org.bouncycastle.math.ec.ECCurve;
import java.math.BigInteger;
import java.util.Objects;

/**
 * ECPoint — Public wrapper around BouncyCastle's internal ECPoint.
 *
 * All other phases continue to import utils.ECPoint unchanged.
 * Internally every operation delegates to BouncyCastle so that
 * secp256k1 arithmetic is handled by a well-audited library.
 *
 * The sentinel INFINITY is the curve's own point-at-infinity,
 * detected via BouncyCastle's isInfinity() method.
 */
public class ECPoint {

    /** The underlying BouncyCastle point (package-visible for ECCUtils). */
    final org.bouncycastle.math.ec.ECPoint bcPoint;

    /** Public coordinate accessors (kept for backward-compat with other phases). */
    public final BigInteger x;
    public final BigInteger y;

    /** Canonical point-at-infinity sentinel (backed by BC's infinity). */
    public static final ECPoint INFINITY = new ECPoint(
            ECCUtils.CURVE.getInfinity());

    // ── Constructors ─────────────────────────────────────────────

    /**
     * Wrap an existing BouncyCastle point.
     * The point is normalized so x/y coordinates are always affine.
     */
    ECPoint(org.bouncycastle.math.ec.ECPoint bcPoint) {
        this.bcPoint = bcPoint.normalize();
        if (bcPoint.isInfinity()) {
            this.x = null;
            this.y = null;
        } else {
            this.x = bcPoint.normalize().getAffineXCoord().toBigInteger();
            this.y = bcPoint.normalize().getAffineYCoord().toBigInteger();
        }
    }

    /**
     * Construct from raw affine coordinates (used by ECCUtils for G).
     */
    public ECPoint(BigInteger x, BigInteger y) {
        if (x == null || y == null) {
            // treat as infinity
            this.bcPoint = ECCUtils.CURVE.getInfinity();
            this.x = null;
            this.y = null;
        } else {
            org.bouncycastle.math.ec.ECPoint p =
                ECCUtils.CURVE.createPoint(x, y);
            this.bcPoint = p.normalize();
            this.x = x;
            this.y = y;
        }
    }

    // ── State checks ─────────────────────────────────────────────

    public boolean isInfinity() {
        return bcPoint.isInfinity();
    }

    // ── Serialization ────────────────────────────────────────────

    /** 64-byte uncompressed representation: x (32 bytes) || y (32 bytes). */
    public byte[] toBytes() {
        if (isInfinity()) return new byte[64];
        byte[] bx = toFixed32(x);
        byte[] by = toFixed32(y);
        byte[] out = new byte[64];
        System.arraycopy(bx, 0, out, 0,  32);
        System.arraycopy(by, 0, out, 32, 32);
        return out;
    }

    private static byte[] toFixed32(BigInteger n) {
        byte[] raw = n.toByteArray();
        byte[] out = new byte[32];
        if (raw.length >= 32) {
            System.arraycopy(raw, raw.length - 32, out, 0, 32);
        } else {
            System.arraycopy(raw, 0, out, 32 - raw.length, raw.length);
        }
        return out;
    }

    // ── Display helpers ──────────────────────────────────────────

    public String toShortHex() {
        if (isInfinity()) return "INFINITY";
        String hex = x.toString(16);
        return hex.substring(0, Math.min(16, hex.length())) + "…";
    }

    public String toHex() {
        if (isInfinity()) return "INFINITY";
        return String.format("(%s, %s)", x.toString(16), y.toString(16));
    }

    // ── Object overrides ─────────────────────────────────────────

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof ECPoint)) return false;
        ECPoint p = (ECPoint) o;
        return Objects.equals(x, p.x) && Objects.equals(y, p.y);
    }

    @Override
    public int hashCode() {
        return Objects.hash(x, y);
    }

    @Override
    public String toString() {
        return isInfinity() ? "ECPoint(∞)" : "ECPoint(" + toShortHex() + ")";
    }
}
