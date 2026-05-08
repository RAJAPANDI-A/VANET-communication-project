#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════
#  build.sh — compile & run ECPP-CLAS with BouncyCastle
#  Usage:
#    chmod +x build.sh
#    ./build.sh            # compile + run
#    ./build.sh compile    # compile only
# ═══════════════════════════════════════════════════════════════
set -e

BC_JAR="lib/bcprov-jdk18on-1.78.1.jar"
BC_URL="https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/1.78.1/bcprov-jdk18on-1.78.1.jar"
OUT="out"
SRC="src"

# ── 1. Download BouncyCastle if not present ───────────────────
mkdir -p lib
if [ ! -f "$BC_JAR" ]; then
    echo "[build] Downloading BouncyCastle 1.78.1 …"
    curl -L "$BC_URL" -o "$BC_JAR"
    echo "[build] Downloaded: $BC_JAR"
fi

# ── 2. Compile ────────────────────────────────────────────────
mkdir -p "$OUT"
echo "[build] Compiling …"
find "$SRC" -name "*.java" > /tmp/sources.txt
javac -cp "$BC_JAR" -d "$OUT" @/tmp/sources.txt
echo "[build] Compiled → $OUT/"

# ── 3. Run (unless 'compile' argument given) ──────────────────
if [ "${1:-run}" != "compile" ]; then
    echo "[build] Running Main …"
    java -cp "$OUT:$BC_JAR" Main
fi
