import phase1.TrustedAuthority;
import phase2.RegistrationPhase;
import phase2.RegistrationPhase.Vehicle;
import phase3.KeySigningPhase;
import phase3.KeySigningPhase.Signature;
import phase4.VerificationPhase;
import phase4.VerificationPhase.VerificationResult;
import phase4.VerificationPhase.TraceRecord;
import phase4.VerificationPhase.BroadcastRecord;
import phase5.OutputPhase;
import dos.DoSGuard;
import dos.DoSGuard.PoWChallenge;
import utils.ECCUtils;

import java.util.*;

/**
 * Main.java — ECPP-CLAS VANET
 * Run modes:
 *   java Main          → interactive terminal menu (Phase 1 auto-initializes)
 *   java Main auto     → run full pipeline automatically
 *   java Main web      → start web server (port 8080)
 */
public class Main {

    static final String RESET  = "\033[0m";
    static final String BOLD   = "\033[1m";
    static final String RED    = "\033[31m";
    static final String GREEN  = "\033[32m";
    static final String YELLOW = "\033[33m";
    static final String BLUE   = "\033[34m";
    static final String CYAN   = "\033[36m";

    private static TrustedAuthority      ta         = null;
    private static DoSGuard              dosGuard   = null;
    private static final List<Vehicle>   vehicles   = new ArrayList<>();
    private static final List<Signature> signatures = new ArrayList<>();
    private static VerificationResult    lastResult = null;
    private static final Scanner         sc         = new Scanner(System.in);

    // ══════════════════════════════════════════════════════
    public static void main(String[] args) throws Exception {
        if (args.length > 0 && args[0].equalsIgnoreCase("web")) {
            WebServer.main(new String[0]); return;
        }
        if (args.length > 0 && args[0].equalsIgnoreCase("auto")) {
            runPipeline(8, 3, MESSAGES); return;
        }
        printBanner();
        runTerminalMenu();
    }

    // ══════════════════════════════════════════════════════
    //  TERMINAL MENU
    // ══════════════════════════════════════════════════════
    static void runTerminalMenu() {
        // ── Auto-initialize Phase 1 on startup ──
        if (ta == null || !ta.isInitialized()) {
            ta       = TrustedAuthority.getInstance();
            dosGuard = DoSGuard.getInstance();
            ta.setup();
        }

        while (true) {
            printMainMenu();
            int choice = readInt("  Select option: ", 0, 5);
            switch (choice) {
                case 1 -> termPhase1();
                case 2 -> termPhase2Menu();
                case 3 -> termPhase3Menu();
                case 4 -> termPhase4Menu();
                case 5 -> termShowStatus();
                case 0 -> { println(GREEN + "\n  Goodbye!" + RESET); return; }
            }
        }
    }

    // ══════════════════════════════════════════════════════
    //  PHASE 1
    // ══════════════════════════════════════════════════════
    static void termPhase1() {
        if (ta != null && ta.isInitialized()) {
            print(YELLOW + "\n  TA already initialized. Re-initialize? (y/n): " + RESET);
            if (!sc.nextLine().trim().equalsIgnoreCase("y")) return;
            resetAll();
        }
        ta       = TrustedAuthority.getInstance();
        dosGuard = DoSGuard.getInstance();
        ta.setup();
        pause();
    }

    // ══════════════════════════════════════════════════════
    //  PHASE 2
    // ══════════════════════════════════════════════════════
    static void termPhase2Menu() {
        if (!checkPhase1()) return;
        while (true) {
            println(BOLD + "\n  ── PHASE 2 — VEHICLE REGISTRATION ──" + RESET);
            println("  Registered: " + CYAN + vehicles.size() + RESET + " vehicles");
            println("  1. Register one vehicle");
            println("  2. Register multiple vehicles");
            println("  3. Show registered vehicles");
            println("  0. Back");
            int c = readInt("\n  Select: ", 0, 3);
            switch (c) {
                case 1 -> termRegisterOne();
                case 2 -> termRegisterMany();
                case 3 -> termShowVehicles();
                case 0 -> { return; }
            }
        }
    }

    static void termRegisterOne() {
        print("  Vehicle ID (e.g. V001): ");
        String vid = sc.nextLine().trim();
        if (vid.isEmpty()) vid = "V" + String.format("%03d", vehicles.size() + 1);
        doRegister(vid);
        pause();
    }

    static void termRegisterMany() {
        int n = readInt("  How many vehicles: ", 1, 50);
        int done = 0;
        for (int i = 0; i < n; i++) {
            String vid = String.format("V%03d", vehicles.size() + 1);
            if (doRegister(vid)) done++;
        }
        println(GREEN + "\n  Registered " + done + "/" + n + " vehicles." + RESET);
        pause();
    }

    static boolean doRegister(String vid) {
        for (Vehicle v : vehicles)
            if (v.vehicleId.equals(vid)) {
                println(YELLOW + "  [!] " + vid + " already registered" + RESET); return false;
            }

        PoWChallenge pow     = new PoWChallenge(2);
        String       ch      = pow.issueChallenge(vid);
        String       sol     = PoWChallenge.solveChallenge(ch, 2);
        if (!pow.verifyResponse(vid, sol)) {
            println(RED + "  Registration failed for " + vid + RESET); return false;
        }

        Vehicle v  = new Vehicle(vid);
        var req    = v.prepareRegistration(ta.getPpub());
        var resp   = RegistrationPhase.taRegisterVehicle(req);
        boolean ok = v.receiveRegistrationResponse(resp);

        if (ok) {
            vehicles.add(v);
            println(GREEN + "  [✓] " + vid + RESET);
            println("      PIDi  : " + v.PIDi.toString(16));
            println("      pski  : " + v.pski.toString(16));
        } else {
            println(RED + "  [✗] Registration failed — " + vid + RESET);
        }
        return ok;
    }

    static void termShowVehicles() {
        println("\n  " + BOLD + "Registered Vehicles (" + vehicles.size() + "):" + RESET);
        if (vehicles.isEmpty()) { println(YELLOW + "  None." + RESET); pause(); return; }
        println("  " + pad("ID", 8) + pad("PIDi", 66) + "pski");
        println("  " + "─".repeat(110));
        for (Vehicle v : vehicles) {
            String pid = v.PIDi != null ? v.PIDi.toString(16) : "-";
            String psk = v.pski != null ? v.pski.toString(16) : "-";
            println("  " + pad(v.vehicleId, 8) + pad(pid, 66) + psk);
        }
        pause();
    }

    // ══════════════════════════════════════════════════════
    //  PHASE 3
    // ══════════════════════════════════════════════════════
    static void termPhase3Menu() {
        if (!checkPhase1()) return;
        if (!checkPhase2()) return;
        while (true) {
            println(BOLD + "\n  ── PHASE 3 — KEY GENERATION & SIGNING ──" + RESET);
            println("  Signatures in batch: " + CYAN + signatures.size() + RESET);
            println("  1. Sign message for one vehicle");
            println("  2. Sign all vehicles");
            println("  3. Show all signatures");
            println("  4. Clear signatures");
            println("  0. Back");
            int c = readInt("\n  Select: ", 0, 4);
            switch (c) {
                case 1 -> termSignOne();
                case 2 -> termSignAll();
                case 3 -> termShowSignatures();
                case 4 -> { signatures.clear(); println(GREEN + "  Cleared." + RESET); pause(); }
                case 0 -> { return; }
            }
        }
    }

    static void termSignOne() {
        println(CYAN + "\n  Available vehicles:" + RESET);
        for (int i = 0; i < vehicles.size(); i++)
            println("  " + (i + 1) + ". " + vehicles.get(i).vehicleId);
        int idx = readInt("  Select vehicle: ", 1, vehicles.size()) - 1;
        Vehicle v = vehicles.get(idx);
        if (v.ski == null) KeySigningPhase.keyGeneration(v);

        print("  Message (Enter for default): ");
        String msg = sc.nextLine().trim();
        if (msg.isEmpty()) msg = "Traffic update from " + v.vehicleId;

        Signature sig = KeySigningPhase.sign(v, msg);
        signatures.add(sig);

        println(GREEN + "\n  [✓] Signed" + RESET);
        println("      Vehicle : " + v.vehicleId);
        println("      PIDi    : " + sig.PIDi.toString(16));
        println("      ski     : " + v.ski.toString(16));
        println("      pki (x) : " + v.pki.x.toString(16));
        println("      Φi      : " + sig.Phi_i.toString(16));
        println("      Message : " + sig.message);
        pause();
    }

    static void termSignAll() {
        signatures.clear();
        println(CYAN + "\n  Signing " + vehicles.size() + " vehicles…" + RESET);
        println("\n  " + BOLD + "PHASE 3 — KEY GENERATION & SIGNING" + RESET);
        println("  " + "─".repeat(100));
        println("  " + pad("Vehicle", 8) + pad("PIDi", 66) + pad("ski", 66) + "Φi");
        println("  " + "─".repeat(220));
        for (int i = 0; i < vehicles.size(); i++) {
            Vehicle v   = vehicles.get(i);
            String  msg = MESSAGES.get(i % MESSAGES.size());
            if (v.ski == null) KeySigningPhase.keyGeneration(v);
            Signature sig = KeySigningPhase.sign(v, msg);
            signatures.add(sig);
            println("  " + pad(v.vehicleId, 8)
                  + pad(sig.PIDi.toString(16), 66)
                  + pad(v.ski.toString(16),    66)
                  + sig.Phi_i.toString(16));
        }
        println("  " + "─".repeat(220));
        println(GREEN + "\n  " + signatures.size() + " signatures generated." + RESET);
        pause();
    }

    static void termShowSignatures() {
        if (signatures.isEmpty()) { println(YELLOW + "  No signatures yet." + RESET); pause(); return; }
        println("\n  " + BOLD + "Batch Signatures (" + signatures.size() + "):" + RESET);
        println("  " + pad("#", 4) + pad("PIDi", 66) + "Message");
        println("  " + "─".repeat(120));
        for (int i = 0; i < signatures.size(); i++) {
            Signature s = signatures.get(i);
            String msg  = s.message.length() > 42 ? s.message.substring(0, 42) + "…" : s.message;
            println("  " + pad(String.valueOf(i + 1), 4)
                  + pad(s.PIDi.toString(16), 66)
                  + msg);
        }
        pause();
    }

    // ══════════════════════════════════════════════════════
    //  PHASE 4
    // ══════════════════════════════════════════════════════
    static void termPhase4Menu() {
        if (!checkPhase1()) return;
        if (!checkPhase2()) return;
        if (!checkPhase3()) return;
        while (true) {
            println(BOLD + "\n  ── PHASE 4 — BATCH VERIFICATION (RSU) ──" + RESET);
            println("  Signatures ready: " + CYAN + signatures.size() + RESET);
            println("  1. Verify — no malicious");
            println("  2. Inject malicious & verify");
            println("  3. Show last result");
            println("  0. Back");
            int c = readInt("\n  Select: ", 0, 3);
            switch (c) {
                case 1 -> termRunVerification(0);
                case 2 -> {
                    int n = readInt("  Malicious signatures to inject: ", 1, signatures.size());
                    termRunVerification(n);
                }
                case 3 -> termShowLastResult();
                case 0 -> { return; }
            }
        }
    }

    static void termRunVerification(int corruptCount) {
        List<Signature> batch   = new ArrayList<>(signatures);
        List<Integer>   indices = new ArrayList<>();
        for (int i = 0; i < signatures.size(); i++) indices.add(i);
        Collections.shuffle(indices);
        int aCorrupt = Math.min(corruptCount, indices.size());
        for (int i = 0; i < aCorrupt; i++)
            batch.set(indices.get(i),
                VerificationPhase.corruptMessage(signatures.get(indices.get(i))));
        Collections.shuffle(batch);

        lastResult = VerificationPhase.runVerification(batch, VerificationPhase.DEFAULT_TIMESTAMP_WINDOW);
        termShowLastResult();
    }

    static void termShowLastResult() {
        if (lastResult == null) {
            println(YELLOW + "  No result yet." + RESET); pause(); return;
        }

        println("\n══════════════════════════════════════════");
        println("  PHASE 4 — RESULT");
        println("══════════════════════════════════════════");

        // Broadcast messages
        if (!lastResult.broadcastRecords.isEmpty()) {
            println(GREEN + BOLD + "  BROADCAST MESSAGES" + RESET);
            println("  " + pad("PIDi", 66) + pad("ID Status", 14) + "Message");
            println("  " + "─".repeat(120));
            for (BroadcastRecord b : lastResult.broadcastRecords)
                println(GREEN + "  " + pad(b.pidHex, 66)
                      + pad("✓ Valid", 14) + b.message + RESET);
            println();
        }

        // Traced — shows both valid-ID (corrupted message) and invalid-ID vehicles
        if (!lastResult.traceRecords.isEmpty()) {
            println(YELLOW + BOLD + "  MALICIOUS VEHICLE ID TRACING" + RESET);
            println("  " + pad("PIDi", 66) + pad("ID Status", 16) + pad("Message", 40) + "Traced To");
            println("  " + "─".repeat(150));
            for (TraceRecord t : lastResult.traceRecords) {
                String idStatus = t.isValidId
                    ? YELLOW + "⚠ Valid ID"   + RESET
                    : RED    + "✗ Invalid ID" + RESET;
                String truncMsg = t.corruptedMessage.length() > 38
                    ? t.corruptedMessage.substring(0, 38) + "…" : t.corruptedMessage;
                println("  " + pad(t.pidHex, 66)
                      + pad(idStatus, 16 + (YELLOW.length() + RESET.length()))
                      + pad(truncMsg, 40)
                      + "→ " + t.realVehicleId);
            }
            println();
        }

        println("  Summary :  Broadcast=" + GREEN + lastResult.validSignatures.size() + RESET
              + "  Traced=" + YELLOW + lastResult.tracedSignatures.size() + RESET);
        println("══════════════════════════════════════════");
        pause();
    }

    // ══════════════════════════════════════════════════════
    //  STATUS
    // ══════════════════════════════════════════════════════
    static void termShowStatus() {
        println("\n  " + BOLD + "── System Status ──" + RESET);
        println("  Phase 1 : " + (ta != null && ta.isInitialized()
                ? GREEN + "Initialized" : RED + "Not run") + RESET);
        println("  Phase 2 : " + (vehicles.isEmpty()
                ? YELLOW + "0 vehicles" : GREEN + vehicles.size() + " vehicles") + RESET);
        println("  Phase 3 : " + (signatures.isEmpty()
                ? YELLOW + "0 signatures" : GREEN + signatures.size() + " signatures") + RESET);
        println("  Phase 4 : " + (lastResult == null
                ? YELLOW + "Not run" : GREEN + lastResult.decision) + RESET);
        pause();
    }

    // ══════════════════════════════════════════════════════
    //  AUTO PIPELINE
    // ══════════════════════════════════════════════════════
    static final List<String> MESSAGES = List.of(
        "Speed limit 60 km/h — school zone ahead",
        "Accident reported at Junction 7 — slow down",
        "Road work on highway — expect delays",
        "Emergency vehicle approaching from behind",
        "Traffic cleared — normal speed resumed",
        "Slippery road ahead — reduce speed",
        "Pedestrian crossing active — stop",
        "Fog warning — low visibility ahead",
        "Speed limit 80 km/h — zone lifted",
        "Bridge load limit — slow down",
        "Tunnel speed limit 40 km/h",
        "Police checkpoint ahead",
        "Merging lanes — keep right",
        "Rest stop 2km ahead",
        "Ambulance approaching from rear",
        "School zone active — drive slow",
        "Road closed — use detour",
        "Normal traffic conditions",
        "Construction zone 500m ahead",
        "Exit road now open"
    );

    public static Map<String, Object> runPipeline(
            int numVehicles, int numMalicious, List<String> messages) {

        printBanner();
        Map<String, Object> results      = new LinkedHashMap<>();
        long                pipelineStart = System.currentTimeMillis();

        // ── Phase 1 ──
        TrustedAuthority lta = TrustedAuthority.getInstance();
        lta.setup();
        DoSGuard lds = DoSGuard.getInstance();
        results.put("phase1", Map.of("status", "ok", "time_ms", 0));

        // ── Phase 2 ──
        System.out.println("\n══════════════════════════════════════════");
        System.out.println("  PHASE 2 — REGISTRATION");
        System.out.println("══════════════════════════════════════════");
        System.out.println("  " + pad("Vehicle", 8) + pad("PIDi", 66) + "pski");
        System.out.println("  " + "─".repeat(140));
        List<Vehicle> lvehicles = new ArrayList<>();
        PoWChallenge  pow       = new PoWChallenge(2);
        for (int i = 1; i <= numVehicles; i++) {
            String vid = String.format("V%03d", i);
            String ch  = pow.issueChallenge(vid);
            pow.verifyResponse(vid, PoWChallenge.solveChallenge(ch, 2));
            Vehicle v   = new Vehicle(vid);
            var req     = v.prepareRegistration(lta.getPpub());
            var resp    = RegistrationPhase.taRegisterVehicle(req);
            if (v.receiveRegistrationResponse(resp)) {
                lvehicles.add(v);
                System.out.println("  " + pad(vid, 8)
                    + pad(v.PIDi.toString(16), 66)
                    + v.pski.toString(16));
            }
        }
        System.out.println("══════════════════════════════════════════");

        // ── Phase 3 ──
        System.out.println("\n══════════════════════════════════════════");
        System.out.println("  PHASE 3 — KEY GENERATION & SIGNING");
        System.out.println("══════════════════════════════════════════");
        System.out.println("  " + pad("Vehicle", 8)
            + pad("PIDi", 66)
            + pad("ski", 66)
            + pad("pki_x", 66)
            + "Φi");
        System.out.println("  " + "─".repeat(280));
        List<Signature> lsigs = new ArrayList<>();
        for (int i = 0; i < lvehicles.size(); i++) {
            Vehicle v   = lvehicles.get(i);
            String  msg = i < messages.size() ? messages.get(i) : "Message from " + v.vehicleId;
            KeySigningPhase.keyGeneration(v);
            Signature sig = KeySigningPhase.sign(v, msg);
            lsigs.add(sig);
            System.out.println("  " + pad(v.vehicleId, 8)
                + pad(sig.PIDi.toString(16), 66)
                + pad(v.ski.toString(16),    66)
                + pad(v.pki.x.toString(16),  66)
                + sig.Phi_i.toString(16));
        }
        System.out.println("══════════════════════════════════════════");

        // ── Phase 4 ──
        List<Signature> batch   = new ArrayList<>(lsigs);
        List<Integer>   indices = new ArrayList<>();
        for (int i = 0; i < lsigs.size(); i++) indices.add(i);
        Collections.shuffle(indices);
        int aCorrupt = Math.min(numMalicious, indices.size());
        for (int i = 0; i < aCorrupt; i++)
            batch.set(indices.get(i), VerificationPhase.corruptMessage(lsigs.get(indices.get(i))));
        Collections.shuffle(batch);

        VerificationResult result = VerificationPhase.runVerification(
                batch, VerificationPhase.DEFAULT_TIMESTAMP_WINDOW);

        System.out.println("\n══════════════════════════════════════════");
        System.out.println("  PHASE 4 — RESULT");
        System.out.println("══════════════════════════════════════════");
        System.out.println("  Timestamp : " + ECCUtils.currentTimestamp());
        System.out.println();

        if (!result.broadcastRecords.isEmpty()) {
            System.out.println("  BROADCAST MESSAGES");
            System.out.println("  " + pad("PIDi", 66) + pad("ID Status", 14) + "Message");
            System.out.println("  " + "─".repeat(120));
            for (BroadcastRecord b : result.broadcastRecords)
                System.out.println("  " + pad(b.pidHex, 66) + pad("Valid", 14) + b.message);
            System.out.println();
        }

        if (!result.traceRecords.isEmpty()) {
            System.out.println("  MALICIOUS VEHICLE ID TRACING");
            System.out.println("  " + pad("PIDi", 66) + pad("ID Status", 14) + pad("Message", 40) + "Traced To");
            System.out.println("  " + "─".repeat(140));
            for (TraceRecord t : result.traceRecords) {
                String idStatus = t.isValidId ? "Valid ID" : "Invalid ID";
                String truncMsg = t.corruptedMessage.length() > 38
                    ? t.corruptedMessage.substring(0, 38) + "…" : t.corruptedMessage;
                System.out.println("  " + pad(t.pidHex, 66)
                    + pad(idStatus, 14)
                    + pad(truncMsg, 40)
                    + "→ " + t.realVehicleId);
            }
            System.out.println();
        }

        System.out.println("  Summary : Broadcast=" + result.validSignatures.size()
            + "  Traced=" + result.tracedSignatures.size());
        System.out.println("══════════════════════════════════════════");

        long total = System.currentTimeMillis() - pipelineStart;
        results.put("total_time_ms", total);
        return results;
    }

    // ══════════════════════════════════════════════════════
    //  HELPERS
    // ══════════════════════════════════════════════════════
    static void resetAll() {
        TrustedAuthority.resetInstance();
        DoSGuard.resetInstance();
        RegistrationPhase.clearRegistry();
        vehicles.clear(); signatures.clear();
        lastResult = null; ta = null; dosGuard = null;
    }

    static void printBanner() {
        System.out.println(CYAN + BOLD);
        System.out.println("  ╔══════════════════════════════════════════════════╗");
        System.out.println("  ║   ECPP-CLAS VANET Security System               ║");
        System.out.println("  ║   Certificateless Aggregate Signature — Java    ║");
        System.out.println("  ╚══════════════════════════════════════════════════╝");
        System.out.println(RESET);
    }

    static void printMainMenu() {
        println(BOLD + "\n  ═══════════ MAIN MENU ═══════════" + RESET);
        println("  " + CYAN + "1." + RESET + " Phase 1 — Re-initialize TA");
        println("  " + CYAN + "2." + RESET + " Phase 2 — Vehicle Registration");
        println("  " + CYAN + "3." + RESET + " Phase 3 — Key Generation & Signing");
        println("  " + CYAN + "4." + RESET + " Phase 4 — Verification");
        println("  " + CYAN + "5." + RESET + " System Status");
        println("  " + CYAN + "0." + RESET + " Exit");
        println(BOLD + "  ════════════════════════════════════" + RESET);
    }

    static int readInt(String prompt, int min, int max) {
        while (true) {
            print(BOLD + prompt + RESET);
            try {
                int v = Integer.parseInt(sc.nextLine().trim());
                if (v >= min && v <= max) return v;
                println(YELLOW + "  Enter a number between " + min + " and " + max + RESET);
            } catch (NumberFormatException e) {
                println(YELLOW + "  Invalid input" + RESET);
            }
        }
    }

    static void pause() {
        print("\n  " + YELLOW + "Press Enter to continue…" + RESET);
        sc.nextLine();
    }

    static void println()         { System.out.println(); }
    static void println(String s) { System.out.println(s); }
    static void print(String s)   { System.out.print(s); }

    static String pad(String s, int w) {
        if (s == null) s = "";
        String plain = s.replaceAll("\033\\[[;\\d]*m", "");
        if (plain.length() >= w) return s + " ";
        return s + " ".repeat(w - plain.length());
    }

    static boolean checkPhase1() {
        if (ta == null || !ta.isInitialized()) {
            println(RED + "\n  Run Phase 1 first!" + RESET); pause(); return false;
        }
        return true;
    }
    static boolean checkPhase2() {
        if (vehicles.isEmpty()) {
            println(RED + "\n  Register vehicles in Phase 2 first!" + RESET); pause(); return false;
        }
        return true;
    }
    static boolean checkPhase3() {
        if (signatures.isEmpty()) {
            println(RED + "\n  Sign messages in Phase 3 first!" + RESET); pause(); return false;
        }
        return true;
    }
}


