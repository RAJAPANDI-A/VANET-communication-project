package dos;

import utils.ECCUtils;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * DoS Prevention Module — 6 Mechanisms
 * ══════════════════════════════════════
 *  1. Rate Limiting          — max N messages per vehicle per window
 *  2. Timestamp Validation   — replay + expired message detection
 *  3. Pseudonym Blacklisting — O(1) block of known malicious IDs
 *  4. Batch Flood Guard      — limit max batch size per RSU interval
 *  5. PoW Challenge-Response — SHA-256 puzzle before registration (anti-Sybil)
 *  6. Progressive Backoff    — exponential backoff on repeated failures
 */
public class DoSGuard {

    // ═════════════════════════════════════════════
    //  1. Rate Limiter
    // ═════════════════════════════════════════════
    public static class RateLimiter {

        private final long windowSec;
        private final int  maxMsgs;
        private final Map<String, List<Long>> buckets = new ConcurrentHashMap<>();

        public RateLimiter(long windowSec, int maxMsgs) {
            this.windowSec = windowSec;
            this.maxMsgs   = maxMsgs;
        }

        public boolean isAllowed(String pidHex) {
            long now = System.currentTimeMillis() / 1000L;
            List<Long> bucket = buckets.computeIfAbsent(pidHex, k -> new ArrayList<>());
            synchronized (bucket) {
                bucket.removeIf(t -> now - t >= windowSec);
                if (bucket.size() >= maxMsgs) {
                    System.out.printf("  [DoS-RateLimit] BLOCKED %s (%d/%d in %ds)%n",
                            pidHex.substring(0, Math.min(14, pidHex.length())),
                            bucket.size(), maxMsgs, windowSec);
                    return false;
                }
                bucket.add(now);
                return true;
            }
        }

        public Map<String, Integer> getStats() {
            long now = System.currentTimeMillis() / 1000L;
            Map<String, Integer> stats = new LinkedHashMap<>();
            for (var e : buckets.entrySet()) {
                synchronized (e.getValue()) {
                    long count = e.getValue().stream().filter(t -> now - t < windowSec).count();
                    stats.put(e.getKey(), (int)count);
                }
            }
            return stats;
        }
    }

    // ═════════════════════════════════════════════
    //  2. Timestamp Validator
    // ═════════════════════════════════════════════
    public static class TimestampValidator {

        private final long windowSec;
        private final Map<String, Long> seen = new ConcurrentHashMap<>();  // key → first_seen

        public TimestampValidator(long windowSec) { this.windowSec = windowSec; }

        /** Returns [ok, reason]. */
        public String[] validate(String pidHex, long Ti) {
            long now   = ECCUtils.currentTimestamp();
            long delta = now - Ti;
            if (delta < 0) return new String[]{"false", "timestamp_future(ΔT=" + delta + "s)"};
            if (delta > windowSec) return new String[]{"false",
                    "timestamp_expired(ΔT=" + delta + "s > window=" + windowSec + "s)"};
            String key = pidHex + ":" + Ti;
            if (seen.containsKey(key))
                return new String[]{"false", "replay_detected(seen@" + seen.get(key) + ")"};
            seen.put(key, now);
            evict(now);
            return new String[]{"true", "ok"};
        }

        private void evict(long now) {
            seen.entrySet().removeIf(e -> now - e.getValue() > windowSec);
        }
    }

    // ═════════════════════════════════════════════
    //  3. Blacklist
    // ═════════════════════════════════════════════
    public static class Blacklist {

        private final Set<String> blacklisted = ConcurrentHashMap.newKeySet();
        private final List<BlacklistRecord> records = new ArrayList<>();

        public synchronized void add(String pidHex, String reason) {
            blacklisted.add(pidHex);
            records.add(new BlacklistRecord(pidHex, reason, ECCUtils.currentTimestamp()));
            System.out.printf("  [DoS-Blacklist] Added %s — reason: %s%n",
                    pidHex.substring(0, Math.min(18, pidHex.length())), reason);
        }

        public boolean isBlocked(String pidHex) { return blacklisted.contains(pidHex); }
        public void remove(String pidHex)        { blacklisted.remove(pidHex); }
        public int  size()                       { return blacklisted.size(); }
        public Set<String> getBlacklisted()      { return Collections.unmodifiableSet(blacklisted); }
        public List<BlacklistRecord> getRecords(){ return records; }
    }

    public static class BlacklistRecord {
        public final String pidHex;
        public final String reason;
        public final long   addedAt;
        public BlacklistRecord(String p, String r, long t) { pidHex=p; reason=r; addedAt=t; }
    }

    // ═════════════════════════════════════════════
    //  4. Batch Flood Guard
    // ═════════════════════════════════════════════
    public static class BatchFloodGuard {

        private final int  maxBatch;
        private final long windowSec;
        private int  count       = 0;
        private long windowStart = System.currentTimeMillis() / 1000L;

        public BatchFloodGuard(int maxBatch, long windowSec) {
            this.maxBatch  = maxBatch;
            this.windowSec = windowSec;
        }

        public synchronized boolean checkBatch(int n) {
            long now = System.currentTimeMillis() / 1000L;
            if (now - windowStart > windowSec) { count = 0; windowStart = now; }
            if (count + n > maxBatch) {
                System.out.printf("  [DoS-FloodGuard] Batch of %d REJECTED — at capacity (%d/%d)%n",
                        n, count, maxBatch);
                return false;
            }
            count += n;
            return true;
        }
    }

    // ═════════════════════════════════════════════
    //  5. PoW Challenge-Response
    // ═════════════════════════════════════════════
    public static class PoWChallenge {

        private final int difficulty;
        private final Map<String, ChallengeEntry> challenges = new ConcurrentHashMap<>();
        private final SecureRandom rng = new SecureRandom();

        public PoWChallenge(int difficulty) { this.difficulty = difficulty; }

        public String issueChallenge(String vehicleId) {
            byte[] nonceBytes = new byte[16];
            rng.nextBytes(nonceBytes);
            String nonce = toHex(nonceBytes);
            challenges.put(vehicleId, new ChallengeEntry(nonce, System.currentTimeMillis()));
            return nonce;
        }

        public boolean verifyResponse(String vehicleId, String solution) {
            ChallengeEntry entry = challenges.get(vehicleId);
            if (entry == null) return false;
            if (System.currentTimeMillis() - entry.issuedMs > 60_000) {
                System.out.println("  [DoS-PoW] Challenge expired for " + vehicleId);
                return false;
            }
            try {
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                String input = entry.nonce + solution;
                byte[] digest = md.digest(input.getBytes(StandardCharsets.UTF_8));
                String hex = toHex(digest);
                String prefix = "0".repeat(difficulty);
                boolean ok = hex.startsWith(prefix);
                if (ok) {
                    challenges.remove(vehicleId);
                    System.out.printf("   ✓ %s ", vehicleId);
                } else {
                    System.out.printf("   ✗ %s ", vehicleId, hex.substring(0,8));
                }
                return ok;
            } catch (Exception e) { return false; }
        }

        /** Client-side solver — brute force until SHA-256(nonce+x) starts with 'difficulty' zeros. */
        public static String solveChallenge(String nonce, int difficulty) {
            String prefix = "0".repeat(difficulty);
            long counter  = 0;
            try {
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                while (true) {
                    String candidate = Long.toString(counter);
                    md.reset();
                    byte[] digest = md.digest((nonce + candidate).getBytes(StandardCharsets.UTF_8));
                    if (toHex(digest).startsWith(prefix)) return candidate;
                    counter++;
                }
            } catch (Exception e) { throw new RuntimeException(e); }
        }

        private static String toHex(byte[] b) {
            StringBuilder sb = new StringBuilder();
            for (byte x : b) sb.append(String.format("%02x", x));
            return sb.toString();
        }

        private static class ChallengeEntry {
            final String nonce; final long issuedMs;
            ChallengeEntry(String n, long t) { nonce=n; issuedMs=t; }
        }
    }

    // ═════════════════════════════════════════════
    //  6. Progressive Backoff
    // ═════════════════════════════════════════════
    public static class BackoffTracker {

        private final long baseSec;
        private final long capSec;
        private final Map<String, Integer> failures      = new ConcurrentHashMap<>();
        private final Map<String, Long>    blockedUntil  = new ConcurrentHashMap<>();

        public BackoffTracker(long baseSec, long capSec) {
            this.baseSec = baseSec;
            this.capSec  = capSec;
        }

        public void recordFailure(String pidHex) {
            int f = failures.merge(pidHex, 1, Integer::sum);
            long backoff = Math.min((long) Math.pow(baseSec, f), capSec);
            long unblockAt = System.currentTimeMillis() / 1000L + backoff;
            blockedUntil.put(pidHex, unblockAt);
            System.out.printf("  [DoS-Backoff] %s backoff=%ds (failure #%d)%n",
                    pidHex.substring(0, Math.min(14, pidHex.length())), backoff, f);
        }

        public boolean isAllowed(String pidHex) {
            Long until = blockedUntil.get(pidHex);
            if (until == null) return true;
            long now = System.currentTimeMillis() / 1000L;
            if (now < until) {
                System.out.printf("  [DoS-Backoff] %s still blocked for %ds%n",
                        pidHex.substring(0, Math.min(14, pidHex.length())), until - now);
                return false;
            }
            return true;
        }

        public void reset(String pidHex) {
            failures.remove(pidHex);
            blockedUntil.remove(pidHex);
        }
    }

    // ═════════════════════════════════════════════
    //  Unified DoSGuard
    // ═════════════════════════════════════════════
    private final RateLimiter       rateLimiter;
    private final TimestampValidator tsValidator;
    private final Blacklist          blacklist;
    private final BatchFloodGuard    floodGuard;
    public  final PoWChallenge       pow;
    private final BackoffTracker     backoff;

    private int allowedCount = 0;
    private int blockedCount = 0;

    public DoSGuard() {
        this.rateLimiter = new RateLimiter(10, 20);
        this.tsValidator = new TimestampValidator(120);
        this.blacklist   = new Blacklist();
        this.floodGuard  = new BatchFloodGuard(200, 5);
        this.pow         = new PoWChallenge(3);
        this.backoff     = new BackoffTracker(2, 128);
    }

    /** Full DoS check for a single incoming message. Returns {ok, reason}. */
    public String[] checkMessage(String pidHex, long Ti) {
        if (blacklist.isBlocked(pidHex)) {
            blockedCount++;
            return new String[]{"false", "blacklisted"};
        }
        if (!backoff.isAllowed(pidHex)) {
            blockedCount++;
            return new String[]{"false", "backoff_active"};
        }
        String[] tsResult = tsValidator.validate(pidHex, Ti);
        if (!"true".equals(tsResult[0])) {
            backoff.recordFailure(pidHex);
            blockedCount++;
            return new String[]{"false", tsResult[1]};
        }
        if (!rateLimiter.isAllowed(pidHex)) {
            backoff.recordFailure(pidHex);
            blockedCount++;
            return new String[]{"false", "rate_limited"};
        }
        allowedCount++;
        return new String[]{"true", "allowed"};
    }

    public void reportMalicious(String pidHex) {
        blacklist.add(pidHex, "malicious_signature_detected");
    }

    public Blacklist    getBlacklist()   { return blacklist; }
    public int          getAllowed()      { return allowedCount; }
    public int          getBlocked()     { return blockedCount; }

    public Map<String, Object> getStats() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("allowed_messages",  allowedCount);
        m.put("blocked_messages",  blockedCount);
        m.put("blacklist_size",    blacklist.size());
        m.put("blacklist_records", blacklist.getRecords());
        return m;
    }

    // ── Singleton ──────────────────────────────────────────────
    private static DoSGuard instance = new DoSGuard();
    public static DoSGuard getInstance() { return instance; }
    public static void resetInstance()   { instance = new DoSGuard(); }

    // ── CLI test ────────────────────────────────────────────────
    public static void main(String[] args) {
        System.out.println("═".repeat(50));
        System.out.println("  DoS Prevention Module — Self Test");
        System.out.println("═".repeat(50));

        DoSGuard guard = new DoSGuard();
        long now = ECCUtils.currentTimestamp();

        System.out.println("\n[Test 1] Rate Limiting");
        for (int i = 0; i < 25; i++) {
            String[] r = guard.checkMessage("0xPID001", now + i);
            if ("false".equals(r[0])) { System.out.println("  Blocked at msg " + (i+1) + ": " + r[1]); break; }
        }

        System.out.println("\n[Test 2] Replay Detection");
        DoSGuard g2 = new DoSGuard();
        System.out.println("  First:  " + Arrays.toString(g2.checkMessage("0xPID002", now)));
        System.out.println("  Replay: " + Arrays.toString(g2.checkMessage("0xPID002", now)));

        System.out.println("\n[Test 3] Blacklist");
        guard.reportMalicious("0xPID003");
        System.out.println("  Result: " + Arrays.toString(guard.checkMessage("0xPID003", now+1)));

        System.out.println("\n[Test 4] PoW (difficulty=3)");
        PoWChallenge pow = new PoWChallenge(3);
        String ch  = pow.issueChallenge("V999");
        String sol = PoWChallenge.solveChallenge(ch, 3);
        pow.verifyResponse("V999", sol);

        System.out.println("\n── Stats ──\n" + guard.getStats());
    }
}
