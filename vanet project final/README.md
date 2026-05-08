# ECPP-CLAS — BouncyCastle Migration

## What changed

Only **two files** were rewritten. Every other source file is untouched.

| File | Change |
|------|--------|
| `src/utils/ECPoint.java` | Now wraps `org.bouncycastle.math.ec.ECPoint` internally. Public API (fields `x`, `y`; method `toBytes()`, `equals()`, `INFINITY`, etc.) is identical, so all phases compile without modification. |
| `src/utils/ECCUtils.java` | `pointAdd` and `scalarMult` now delegate to BouncyCastle's secp256k1 implementation. `G`, `N`, `P` are read from BouncyCastle's `CustomNamedCurves`. Hash functions `H1`–`H4`, `hashIdentity`, and all helpers are unchanged. |

### Why these two files only?

All other phases (`TrustedAuthority`, `RegistrationPhase`, `KeySigningPhase`,
`VerificationPhase`, `OutputPhase`, `DoSGuard`) only call the public methods
of `ECCUtils` and `ECPoint` — they never do raw field arithmetic themselves.
Replacing the two utility files is therefore sufficient.

---

## Dependency

**BouncyCastle** — `bcprov-jdk18on` version **1.78.1**

```
groupId:    org.bouncycastle
artifactId: bcprov-jdk18on
version:    1.78.1
```

> If you are on Java 8–15, use `bcprov-jdk15on` instead — same version number, same API.

---

## Build options

### Option A — Maven (recommended)

```bash
mvn package          # compiles + creates fat JAR in target/
java -jar target/ecpp-clas-1.0.0.jar
```

### Option B — Shell script (no Maven needed)

```bash
chmod +x build.sh
./build.sh           # downloads BC jar, compiles, runs Main
./build.sh compile   # compile only
```

The script downloads `bcprov-jdk18on-1.78.1.jar` into `lib/` automatically on
first run.

### Option C — Manual javac

```bash
# 1. Put bcprov-jdk18on-1.78.1.jar in lib/
# 2. Compile
find src -name "*.java" > sources.txt
javac -cp lib/bcprov-jdk18on-1.78.1.jar -d out @sources.txt
# 3. Run
java -cp out:lib/bcprov-jdk18on-1.78.1.jar Main
```

---

## Project layout

```
ecpp-clas/
├── pom.xml                          ← Maven build file
├── build.sh                         ← Script build (no Maven)
├── lib/
│   └── bcprov-jdk18on-1.78.1.jar   ← downloaded by build.sh
└── src/
    ├── Main.java
    ├── WebServer.java
    ├── utils/
    │   ├── ECPoint.java             ← CHANGED (BC wrapper)
    │   └── ECCUtils.java            ← CHANGED (BC operations)
    ├── phase1/ TrustedAuthority.java
    ├── phase2/ RegistrationPhase.java
    ├── phase3/ KeySigningPhase.java
    ├── phase4/ VerificationPhase.java
    ├── phase5/ OutputPhase.java
    └── dos/    DoSGuard.java
```

---

## Key API mapping (old hand-rolled → BouncyCastle)

| Old (hand-rolled) | New (BouncyCastle) |
|---|---|
| `ECPoint.INFINITY` | `new ECPoint(CURVE.getInfinity())` |
| Manual double-and-add loop | `point.bcPoint.multiply(k).normalize()` |
| Manual λ-formula for point add | `p1.bcPoint.add(p2.bcPoint).normalize()` |
| `A`, `B`, `P`, `N` hard-coded | Read from `CustomNamedCurves.getByName("secp256k1")` |
| `modInv(a, mod)` — Fermat | Kept (used in display; BC uses it internally too) |

---

## No bilinear pairings

BouncyCastle supports pairing-based curves (BN256, BLS12-381) through a
separate module (`bcpkix`, `bctls`). This project uses **only standard ECC**
on secp256k1 — no pairings are involved, so only `bcprov` is needed.
