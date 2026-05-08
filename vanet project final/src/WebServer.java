import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpExchange;
import phase1.TrustedAuthority;
import phase2.RegistrationPhase;
import phase2.RegistrationPhase.Vehicle;
import phase3.KeySigningPhase;
import phase3.KeySigningPhase.Signature;
import phase4.VerificationPhase;
import phase4.VerificationPhase.VerificationResult;
import phase4.VerificationPhase.TraceRecord;
import phase4.VerificationPhase.BroadcastRecord;
import phase4.VerificationPhase.VerificationStats;
// BlockRecord removed — all malicious signatures now go to TRACE
import phase5.OutputPhase;
import dos.DoSGuard;
import dos.DoSGuard.PoWChallenge;
import utils.ECCUtils;

import java.io.*;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.Executors;

public class WebServer {

    private static TrustedAuthority  ta       = TrustedAuthority.getInstance();
    private static DoSGuard          dosGuard = DoSGuard.getInstance();
    private static VerificationStats stats    = new VerificationStats();

    private static final Map<String, Vehicle> vehicles   = new LinkedHashMap<>();
    private static final List<Signature>      signatures = new ArrayList<>();
    private static VerificationResult lastResult = null;

    public static void main(String[] args) throws Exception {
        int port = 8080;
        HttpServer server = HttpServer.create(new InetSocketAddress(port), 0);
        server.setExecutor(Executors.newFixedThreadPool(4));

        server.createContext("/",              e -> sendHtml(e, HTML));
        server.createContext("/api/phase1",    WebServer::handlePhase1);
        server.createContext("/api/phase2",    WebServer::handlePhase2);
        server.createContext("/api/phase3",    WebServer::handlePhase3);
        server.createContext("/api/phase4",    WebServer::handlePhase4);
        server.createContext("/api/dashboard", WebServer::handleDashboard);
        server.start();

        System.out.printf("%n╔══════════════════════════════════════════════════╗%n");
        System.out.printf("║   ECPP-CLAS VANET  — Web UI                     ║%n");
        System.out.printf("║   Open  http://localhost:%d  in your browser    ║%n", port);
        System.out.printf("╚══════════════════════════════════════════════════╝%n");
    }

    // ── HTTP helpers ───────────────────────────────────────────
    private static void sendJson(HttpExchange e, int code, String json) throws IOException {
        byte[] b = json.getBytes(StandardCharsets.UTF_8);
        e.getResponseHeaders().set("Content-Type","application/json");
        e.getResponseHeaders().set("Access-Control-Allow-Origin","*");
        e.sendResponseHeaders(code, b.length);
        try (OutputStream o = e.getResponseBody()) { o.write(b); }
    }
    private static void sendHtml(HttpExchange e, String html) throws IOException {
        byte[] b = html.getBytes(StandardCharsets.UTF_8);
        e.getResponseHeaders().set("Content-Type","text/html; charset=utf-8");
        e.sendResponseHeaders(200, b.length);
        try (OutputStream o = e.getResponseBody()) { o.write(b); }
    }
    private static String body(HttpExchange e) throws IOException {
        return new String(e.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
    }
    private static Map<String,String> parseJson(String json) {
        Map<String,String> m = new LinkedHashMap<>();
        json = json.trim().replaceAll("[{}\"\\s]","");
        if (json.isEmpty()) return m;
        for (String pair : json.split(",")) {
            String[] kv = pair.split(":",2);
            if (kv.length == 2) m.put(kv[0].trim(), kv[1].trim());
        }
        return m;
    }

    // ── Phase 1 ───────────────────────────────────────────────
    private static void handlePhase1(HttpExchange e) throws IOException {
        try {
            TrustedAuthority.resetInstance();
            vehicles.clear(); signatures.clear(); lastResult = null;
            RegistrationPhase.clearRegistry();
            ta = TrustedAuthority.getInstance();
            ta.setup();
            // Return full alpha and Ppub
            String alpha = ta.getAlpha().toString(16);
            String ppubX = ta.getPpub().x.toString(16);
            String ppubY = ta.getPpub().y.toString(16);
            sendJson(e, 200, String.format(
                "{\"status\":\"ok\",\"alpha\":\"%s\",\"ppub_x\":\"%s\",\"ppub_y\":\"%s\"}",
                alpha, ppubX, ppubY));
        } catch (Exception ex) { sendJson(e, 500, obj("error", esc(ex.getMessage()))); }
    }

    // ── Phase 2 ───────────────────────────────────────────────
    private static void handlePhase2(HttpExchange e) throws IOException {
        String path = e.getRequestURI().getPath();
        try {
            if (!ta.isInitialized()) { sendJson(e, 400, obj("error","Run Phase 1 first")); return; }

            if (path.endsWith("register")) {
                String vid = parseJson(body(e)).getOrDefault("vehicle_id","V001");
                Vehicle v  = registerOne(vid);
                if (v != null) {
                    sendJson(e, 200, String.format(
                        "{\"status\":\"ok\",\"vehicle_id\":\"%s\",\"PIDi\":\"%s\",\"pski\":\"%s\"}",
                        vid, v.PIDi.toString(16), v.pski.toString(16)));
                } else {
                    sendJson(e, 200, obj("status","failed","vehicle_id",vid));
                }
            } else if (path.endsWith("bulk")) {
                int n = Integer.parseInt(parseJson(body(e)).getOrDefault("count","5"));
                StringBuilder sb = new StringBuilder("[");
                for (int i = 0; i < n; i++) {
                    String vid = String.format("V%03d", vehicles.size() + 1);
                    Vehicle v  = registerOne(vid);
                    if (v != null) {
                        if (sb.length() > 1) sb.append(",");
                        sb.append(String.format("{\"id\":\"%s\",\"PIDi\":\"%s\",\"pski\":\"%s\"}",
                            vid, v.PIDi.toString(16), v.pski.toString(16)));
                    }
                }
                sb.append("]");
                sendJson(e, 200, "{\"status\":\"ok\",\"vehicles\":" + sb + "}");
            } else {
                // list
                StringBuilder sb = new StringBuilder("[");
                for (Vehicle v : vehicles.values()) {
                    if (sb.length() > 1) sb.append(",");
                    sb.append(String.format("{\"id\":\"%s\",\"PIDi\":\"%s\",\"pski\":\"%s\"}",
                        v.vehicleId, v.PIDi.toString(16), v.pski.toString(16)));
                }
                sb.append("]");
                sendJson(e, 200, "{\"vehicles\":" + sb + "}");
            }
        } catch (Exception ex) { sendJson(e, 500, obj("error", esc(ex.getMessage()))); }
    }

    private static Vehicle registerOne(String vid) {
        try {
            PoWChallenge pow = new PoWChallenge(2);
            pow.verifyResponse(vid, PoWChallenge.solveChallenge(pow.issueChallenge(vid), 2));
            Vehicle v   = new Vehicle(vid);
            var req     = v.prepareRegistration(ta.getPpub());
            var resp    = RegistrationPhase.taRegisterVehicle(req);
            if (v.receiveRegistrationResponse(resp)) {
                KeySigningPhase.keyGeneration(v);
                vehicles.put(vid, v);
                return v;
            }
        } catch (Exception ignored) {}
        return null;
    }

    // ── Phase 3 ───────────────────────────────────────────────
    private static void handlePhase3(HttpExchange e) throws IOException {
        String path = e.getRequestURI().getPath();
        try {
            if (path.endsWith("sign")) {
                Map<String,String> b = parseJson(body(e));
                String vid = b.getOrDefault("vehicle_id","V001");
                String msg = b.getOrDefault("message","Traffic update");
                Vehicle v  = vehicles.get(vid);
                if (v == null) { sendJson(e, 400, obj("error","Vehicle not registered")); return; }
                Signature sig = KeySigningPhase.sign(v, msg);
                signatures.add(sig);
                sendJson(e, 200, String.format(
                    "{\"status\":\"ok\",\"vehicle_id\":\"%s\",\"PIDi\":\"%s\"," +
                    "\"ski\":\"%s\",\"pki_x\":\"%s\",\"pki_y\":\"%s\",\"Phi\":\"%s\",\"message\":\"%s\"}",
                    vid, sig.PIDi.toString(16), v.ski.toString(16),
                    v.pki.x.toString(16), v.pki.y.toString(16),
                    sig.Phi_i.toString(16), esc(sig.message)));

            } else if (path.endsWith("signall")) {
                if (vehicles.isEmpty()) { sendJson(e, 400, obj("error","No vehicles registered")); return; }
                signatures.clear();
                List<String> allMsgs = List.of(
                    "Speed limit 60 km/h — school zone ahead",
                    "Accident reported at Junction 7 — slow down",
                    "Road work on highway — expect delays",
                    "Emergency vehicle approaching",
                    "Traffic cleared — normal speed",
                    "Slippery road ahead — reduce speed",
                    "Pedestrian crossing active — stop",
                    "Fog warning — low visibility ahead"
                );
                int idx = 0;
                StringBuilder sb = new StringBuilder("[");
                for (Vehicle v : vehicles.values()) {
                    Signature sig = KeySigningPhase.sign(v, allMsgs.get(idx % allMsgs.size()));
                    signatures.add(sig);
                    if (sb.length() > 1) sb.append(",");
                    sb.append(String.format(
                        "{\"id\":\"%s\",\"PIDi\":\"%s\",\"ski\":\"%s\",\"pki_x\":\"%s\",\"Phi\":\"%s\",\"msg\":\"%s\"}",
                        v.vehicleId, sig.PIDi.toString(16), v.ski.toString(16),
                        v.pki.x.toString(16), sig.Phi_i.toString(16), esc(allMsgs.get(idx % allMsgs.size()))));
                    idx++;
                }
                sb.append("]");
                sendJson(e, 200, "{\"status\":\"ok\",\"signed\":" + signatures.size() + ",\"signatures\":" + sb + "}");

            } else {
                // list
                StringBuilder sb = new StringBuilder("[");
                for (int i = 0; i < signatures.size(); i++) {
                    Signature s = signatures.get(i);
                    if (i > 0) sb.append(",");
                    sb.append(String.format("{\"i\":%d,\"PIDi\":\"%s\",\"msg\":\"%s\",\"forged\":%b}",
                        i, s.PIDi.toString(16).substring(0,16)+"…", esc(s.message), s.forged));
                }
                sb.append("]");
                sendJson(e, 200, "{\"signatures\":" + sb + "}");
            }
        } catch (Exception ex) { sendJson(e, 500, obj("error", esc(ex.getMessage()))); }
    }

    // ── Phase 4 ───────────────────────────────────────────────
    private static void handlePhase4(HttpExchange e) throws IOException {
        String path = e.getRequestURI().getPath();
        try {
            if (path.endsWith("verify")) {
                if (signatures.isEmpty()) {
                    sendJson(e, 400, obj("error","No signatures — run Phase 3 first")); return;
                }
                Map<String,String> b   = parseJson(body(e));
                long tsw               = Long.parseLong(b.getOrDefault("timestamp_window","120"));
                int  maliciousCount    = Integer.parseInt(b.getOrDefault("malicious_count","0"));

                List<Signature> sigs   = new ArrayList<>(signatures);
                List<Integer>   indices = new ArrayList<>();
                for (int i = 0; i < sigs.size(); i++) indices.add(i);
                Collections.shuffle(indices);

                // Inject only corrupted messages (no fake/block — all malicious go to TRACE)
                int aCorrupt = Math.min(maliciousCount, indices.size());
                for (int i = 0; i < aCorrupt; i++)
                    sigs.set(indices.get(i), VerificationPhase.corruptMessage(sigs.get(indices.get(i))));
                Collections.shuffle(sigs);

                lastResult = VerificationPhase.runVerification(sigs, tsw);
                stats.update(lastResult);

                // Build broadcast JSON
                StringBuilder broadJson = new StringBuilder("[");
                for (BroadcastRecord br : lastResult.broadcastRecords) {
                    if (broadJson.length() > 1) broadJson.append(",");
                    broadJson.append(String.format("{\"pid\":\"%s\",\"msg\":\"%s\"}",
                        br.pidHex.substring(0, Math.min(14, br.pidHex.length()))+"…", esc(br.message)));
                }
                broadJson.append("]");

                // Build trace JSON — each entry has validId flag for UI coloring
                StringBuilder malJson = new StringBuilder("[");
                for (TraceRecord t : lastResult.traceRecords) {
                    if (malJson.length() > 1) malJson.append(",");
                    malJson.append(String.format(
                        "{\"pid\":\"%s\",\"msg\":\"%s\",\"tracedTo\":\"%s\",\"validId\":%b,\"reason\":\"%s\"}",
                        t.pidHex.substring(0, Math.min(14, t.pidHex.length()))+"…",
                        esc(t.corruptedMessage),
                        esc(t.realVehicleId),
                        t.isValidId,
                        t.reason));
                }
                malJson.append("]");

                sendJson(e, 200, String.format(
                    "{\"decision\":\"%s\",\"timestamp\":%d,\"valid\":%d,\"traced\":%d," +
                    "\"broadcastRecords\":%s,\"traceRecords\":%s}",
                    lastResult.decision,
                    ECCUtils.currentTimestamp(),
                    lastResult.validSignatures.size(),
                    lastResult.tracedSignatures.size(),
                    broadJson, malJson));

            } else if (path.endsWith("stats")) {
                sendJson(e, 200, mapToJson(stats.toMap()));
            } else {
                sendJson(e, 200, obj("status","ok"));
            }
        } catch (Exception ex) { sendJson(e, 500, obj("error", esc(ex.getMessage()))); }
    }


    // ── Dashboard ─────────────────────────────────────────────
    private static void handleDashboard(HttpExchange e) throws IOException {
        sendJson(e, 200, obj(
            "vehicles",   String.valueOf(vehicles.size()),
            "signatures", String.valueOf(signatures.size()),
            "traced",     String.valueOf(stats.totalTraced),
            "broadcast",  String.valueOf(stats.totalBroadcast)
        ));
    }

    // ── JSON helpers ───────────────────────────────────────────
    private static String esc(String s) {
        if (s == null) return "";
        return s.replace("\\","\\\\").replace("\"","'").replace("\n"," ");
    }
    private static String obj(String... kvs) {
        StringBuilder sb = new StringBuilder("{");
        for (int i = 0; i < kvs.length - 1; i += 2) {
            if (i > 0) sb.append(",");
            sb.append("\"").append(kvs[i]).append("\":\"").append(kvs[i+1]).append("\"");
        }
        return sb.append("}").toString();
    }
    private static String mapToJson(Map<String,Object> m) {
        StringBuilder sb = new StringBuilder("{");
        boolean first = true;
        for (var entry : m.entrySet()) {
            if (!first) sb.append(",");
            first = false;
            sb.append("\"").append(entry.getKey()).append("\":");
            Object v = entry.getValue();
            if (v instanceof Number) sb.append(v);
            else sb.append("\"").append(esc(String.valueOf(v))).append("\"");
        }
        return sb.append("}").toString();
    }

    // ══════════════════════════════════════════════════════════
    //  HTML — Web UI
    // ══════════════════════════════════════════════════════════
    private static final String HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ECPP-CLAS VANET</title>
<style>
:root{--bg:#0f1117;--card:#1a1d2e;--card2:#222640;--accent:#4f8ef7;--green:#2ecc71;--red:#e74c3c;--yellow:#f39c12;--text:#e2e8f0;--muted:#8892a4;--border:#2d3354}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text);font-family:'Segoe UI',sans-serif;min-height:100vh}
header{background:var(--card);border-bottom:1px solid var(--border);padding:16px 28px;display:flex;align-items:center;gap:14px}
header h1{font-size:1.15rem;font-weight:700;color:#fff}
header .badge{font-size:.75rem;color:var(--muted);background:var(--card2);padding:3px 10px;border-radius:20px}
.layout{display:grid;grid-template-columns:200px 1fr;min-height:calc(100vh - 57px)}
nav{background:var(--card);border-right:1px solid var(--border);padding:16px 0}
nav a{display:block;padding:10px 22px;color:var(--muted);text-decoration:none;font-size:.875rem;cursor:pointer;transition:all .15s;border-left:3px solid transparent}
nav a:hover,nav a.active{color:var(--text);background:var(--card2);border-left-color:var(--accent)}
nav .sep{padding:8px 22px;font-size:.7rem;color:var(--border);text-transform:uppercase;letter-spacing:.08em;margin-top:6px}
main{padding:24px 28px;overflow-y:auto}
.page{display:none}.page.active{display:block}
h2{font-size:1.05rem;font-weight:600;margin-bottom:16px;color:#fff}
.card{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:18px;margin-bottom:14px}
.card h3{font-size:.78rem;font-weight:600;color:var(--muted);text-transform:uppercase;letter-spacing:.05em;margin-bottom:12px}
.btn{display:inline-flex;align-items:center;gap:6px;padding:8px 18px;border:none;border-radius:7px;font-size:.85rem;font-weight:600;cursor:pointer;transition:all .15s}
.btn-primary{background:var(--accent);color:#fff}.btn-primary:hover{opacity:.85}
.btn-success{background:var(--green);color:#fff}.btn-success:hover{opacity:.85}
.btn-sm{padding:5px 12px;font-size:.78rem}
input,select,textarea{width:100%;background:var(--card2);border:1px solid var(--border);color:var(--text);padding:7px 11px;border-radius:6px;font-size:.85rem;margin-bottom:9px;outline:none}
input:focus,select:focus{border-color:var(--accent)}
label{font-size:.78rem;color:var(--muted);display:block;margin-bottom:3px}
.tag{display:inline-flex;align-items:center;gap:5px;padding:3px 10px;border-radius:20px;font-size:.75rem;font-weight:600}
.tag.ok{background:rgba(46,204,113,.15);color:var(--green)}
.tag.err{background:rgba(231,76,60,.15);color:var(--red)}
.tag.warn{background:rgba(243,156,18,.15);color:var(--yellow)}
.tag.info{background:rgba(79,142,247,.15);color:var(--accent)}
table{width:100%;border-collapse:collapse;font-size:.82rem}
th{text-align:left;padding:7px 10px;color:var(--muted);font-size:.75rem;border-bottom:1px solid var(--border)}
td{padding:7px 10px;border-bottom:1px solid rgba(45,51,84,.4);word-break:break-all}
.mono{font-family:monospace;font-size:.73rem;color:var(--accent)}
pre{background:var(--card2);border:1px solid var(--border);border-radius:8px;padding:12px;font-size:.75rem;font-family:monospace;max-height:320px;overflow-y:auto;white-space:pre-wrap;line-height:1.7;color:#a8d8ea;word-break:break-all}
.row2{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-bottom:14px}
.kv{display:flex;flex-direction:column;gap:3px;margin-bottom:10px}
.kv .k{font-size:.7rem;color:var(--muted);text-transform:uppercase;letter-spacing:.05em}
.kv .v{font-family:monospace;font-size:.72rem;color:var(--accent);word-break:break-all;background:var(--card2);padding:6px 8px;border-radius:5px;border:1px solid var(--border)}
.flow-steps{display:flex;align-items:center;gap:0;margin-bottom:20px;flex-wrap:wrap}
.flow-step{background:var(--card2);border:2px solid var(--border);border-radius:8px;padding:10px 16px;font-size:.82rem;text-align:center;min-width:120px;transition:all .3s}
.flow-step .snum{display:block;font-size:.65rem;color:var(--muted);margin-bottom:3px}
.flow-step .slbl{font-weight:600;color:var(--text)}
.flow-step.active{border-color:var(--accent);background:rgba(79,142,247,.1)}
.flow-step.done-ok{border-color:var(--green);background:rgba(46,204,113,.08)}
.flow-step.done-err{border-color:var(--red);background:rgba(231,76,60,.08)}
.flow-arrow{padding:0 8px;color:var(--muted);font-size:1.1rem}
.toast{position:fixed;bottom:20px;right:20px;background:var(--card2);border:1px solid var(--border);padding:10px 18px;border-radius:8px;font-size:.85rem;z-index:9999;opacity:0;transition:opacity .3s}
.toast.show{opacity:1}
</style>
</head>
<body>
<header>
  <div style="font-size:1.4rem">🔐</div>
  <h1>ECPP-CLAS VANET Security System</h1>
  <span class="badge">secp256k1 · Certificateless Aggregate Signature</span>
  <div style="margin-left:auto" id="sys-status"><span class="tag info">Not Initialized</span></div>
</header>
<div class="layout">
  <nav>
    <div class="sep">Protocol Phases</div>
    <a onclick="go('phase1',this)" class="active">Phase 1 — Init (TA)</a>
    <a onclick="go('phase2',this)">Phase 2 — Register</a>
    <a onclick="go('phase3',this)">Phase 3 — Sign</a>
    <a onclick="go('phase4',this)">Phase 4 — Verify</a>
    <div class="sep">Analysis</div>
    <a onclick="go('perf',this)">📊 Performance Analysis</a>
  </nav>
  <main>

    <!-- PHASE 1 -->
    <div id="page-phase1" class="page active">
      <h2>Phase 1 — Initialization (Trusted Authority)</h2>
      <div class="row2">
        <div class="card">
          <h3>TA Setup</h3>
          <p style="font-size:.82rem;color:var(--muted);margin-bottom:14px;line-height:1.6">
            The Trusted Authority (TA) generates the master private key α and the system public key
            P<sub>pub</sub> = α·G using the secp256k1 elliptic curve.
            Hash function H(domain, inputs) = SHA-256(domain ‖ inputs) mod q.
          </p>
          <button class="btn btn-primary" onclick="runPhase1()">Run Setup</button>
        </div>
        <div class="card">
          <h3>Result</h3>
          <div id="p1-result" style="display:none">
            <div class="kv"><div class="k">α — Master Private Key</div><div class="v" id="p1-alpha">—</div></div>
            <div class="kv"><div class="k">P<sub>pub</sub> = α·G — System Public Key (x)</div><div class="v" id="p1-ppubx">—</div></div>
            <div class="kv"><div class="k">P<sub>pub</sub> — y coordinate</div><div class="v" id="p1-ppuby">—</div></div>
            <div style="margin-top:8px"><span class="tag info">Curve: secp256k1</span> <span class="tag info" style="margin-left:4px">Hash: H(domain, ·)</span></div>
          </div>
          <p id="p1-placeholder" style="color:var(--muted);font-size:.83rem">Click Run Setup to initialize.</p>
        </div>
      </div>
    </div>

    <!-- PHASE 2 -->
    <div id="page-phase2" class="page">
      <h2>Phase 2 — Vehicle Registration</h2>
      <div class="row2">
        <div class="card">
          <h3>Register Vehicles</h3>
          <label>Vehicle ID</label>
          <input id="reg-vid" value="V001">
          <button class="btn btn-primary btn-sm" onclick="reg1()">Register One</button>
          <div style="margin-top:12px">
            <label>Bulk — how many?</label>
            <input id="reg-n" type="number" value="5" min="1" max="20">
            <button class="btn btn-success btn-sm" onclick="regN()">Register N Vehicles</button>
          </div>
        </div>
        <div class="card">
          <h3>Registered Vehicles</h3>
          <div id="v-table"><p style="color:var(--muted);font-size:.83rem">None yet.</p></div>
        </div>
      </div>
    </div>

    <!-- PHASE 3 -->
    <div id="page-phase3" class="page">
      <h2>Phase 3 — Key Generation & Message Signing</h2>
      <div class="row2">
        <div class="card">
          <h3>Sign a Message</h3>
          <label>Vehicle</label><select id="sign-vid"></select>
          <label>Message</label>
          <textarea id="sign-msg" rows="2">Speed limit 60 km/h — school zone ahead</textarea>
          <button class="btn btn-primary" onclick="signMsg()">Sign</button>
          <div style="margin-top:10px;padding-top:10px;border-top:1px solid var(--border)">
            <p style="font-size:.78rem;color:var(--muted);margin-bottom:8px">Sign all registered vehicles</p>
            <button class="btn btn-success" onclick="signAll()">Sign All Vehicles</button>
          </div>
        </div>
        <div class="card">
          <h3>Signing Output</h3>
          <div id="p3-result"><p style="color:var(--muted);font-size:.83rem">No signature yet.</p></div>
        </div>
      </div>
      <div class="card">
        <h3>All Signed Messages</h3>
        <div id="sig-table"><p style="color:var(--muted);font-size:.83rem">None yet.</p></div>
      </div>
    </div>

    <!-- PHASE 4 -->
    <div id="page-phase4" class="page">
      <h2>Phase 4 — Batch Verification (RSU)</h2>
      <div class="row2">
        <div class="card">
          <h3>Settings</h3>
          <label>Timestamp Window (seconds)</label>
          <input id="ts-win" type="number" value="120">
          <label>Number of Malicious Signatures to Inject</label>
          <input id="mal-count" type="number" value="0" min="0">
          <p style="font-size:.74rem;color:var(--muted);margin-bottom:10px">
            Injected signatures have their messages corrupted in transit. All malicious
            signatures are traced — showing valid vs invalid vehicle IDs.
          </p>
          <button class="btn btn-primary" onclick="runVerify()">Run Verification</button>
        </div>
        <div class="card">
          <h3>Verification Flow</h3>
          <div class="flow-steps">
            <div class="flow-step" id="fs1"><span class="snum">Step 1</span><span class="slbl">ID Check</span></div>
            <span class="flow-arrow">→</span>
            <div class="flow-step" id="fs2"><span class="snum">Step 2</span><span class="slbl">Timestamp</span></div>
            <span class="flow-arrow">→</span>
            <div class="flow-step" id="fs3"><span class="snum">Step 3</span><span class="slbl">Batch Verify</span></div>
            <span class="flow-arrow">→</span>
            <div class="flow-step" id="fs4"><span class="snum">Step 4</span><span class="slbl">Decision</span></div>
          </div>
          <div id="p4-counts" style="display:flex;gap:8px;flex-wrap:wrap"></div>
        </div>
      </div>

      <!-- Results -->
      <div id="p4-result" style="display:none">
        <div class="row2">
          <div class="card">
            <h3 style="color:var(--green)">✓ Valid Vehicle IDs — Broadcast</h3>
            <div id="broadcast-list"></div>
          </div>
          <div class="card">
            <h3 style="color:var(--red)">🔍 Malicious Vehicle ID Tracing</h3>
            <div id="trace-list"></div>
          </div>
        </div>
      </div>
    </div>

   
    <!-- PERFORMANCE ANALYSIS -->
    <div id="page-perf" class="page">
      <h2>Performance Analysis</h2>

      <!-- Operation Reference Table -->
      <div class="card" style="margin-bottom:18px">
        <h3>Operation Type Reference</h3>
        <table>
          <tr><th>Operation Type</th><th>Symbol</th><th>Time Cost (ms)</th></tr>
          <tr><td>Hash Function (SHA-256)</td><td><span class="tag info">T<sub>h</sub></span></td><td>0.12</td></tr>
          <tr><td>ECC Scalar Multiplication</td><td><span class="tag warn">T<sub>m</sub></span></td><td>0.85</td></tr>
          <tr><td>ECC Point Addition</td><td><span class="tag ok">T<sub>a</sub></span></td><td>0.07</td></tr>
        </table>
      </div>

      <!-- COMPUTATIONAL COST -->
      <div class="card" style="margin-bottom:18px">
        <h3>Computational Cost Analysis</h3>
        <div style="display:flex;align-items:center;gap:10px;margin-bottom:14px">
          <span style="font-size:.8rem;color:var(--muted)">Live update based on current system state</span>
          <span id="comp-live-badge" class="tag info" style="margin-left:auto">Waiting…</span>
        </div>
        <div class="row2" style="gap:20px">
          <div>
            <table id="comp-table">
              <tr>
                <th>Entity</th>
                <th>T<sub>m</sub> Count</th>
                <th>T<sub>h</sub> Count</th>
                <th>T<sub>a</sub> Count</th>
                <th>Total Cost (ms)</th>
              </tr>
              <tr><td>Vehicle</td><td id="v-tm">—</td><td id="v-th">—</td><td id="v-ta">—</td><td id="v-total">—</td></tr>
              <tr><td>RSU</td>    <td id="r-tm">—</td><td id="r-th">—</td><td id="r-ta">—</td><td id="r-total">—</td></tr>
              <tr><td>Trusted Authority</td><td id="t-tm">—</td><td id="t-th">—</td><td id="t-ta">—</td><td id="t-total">—</td></tr>
            </table>
          </div>
          <div>
            <p style="font-size:.72rem;color:var(--muted);margin-bottom:8px;text-transform:uppercase;letter-spacing:.05em">Overhead (ms)</p>
            <svg id="comp-chart" viewBox="0 0 340 180" xmlns="http://www.w3.org/2000/svg" style="width:100%;max-width:380px;display:block">
              <line x1="40" y1="10" x2="40" y2="150" stroke="#2d3354" stroke-width="1"/>
              <line x1="40" y1="150" x2="330" y2="150" stroke="#2d3354" stroke-width="1"/>
              <!-- Y-axis labels filled dynamically -->
              <g id="comp-y-labels" font-size="9" fill="#8892a4"></g>
              <!-- Bars -->
              <rect id="comp-bar-v" x="60"  y="150" width="60" height="0" fill="#2ecc71" rx="3"/>
              <rect id="comp-bar-r" x="150" y="150" width="60" height="0" fill="#7b68ee" rx="3"/>
              <rect id="comp-bar-t" x="240" y="150" width="60" height="0" fill="#e07b54" rx="3"/>
              <!-- Value labels -->
              <text id="comp-val-v" x="90"  y="148" text-anchor="middle" font-size="9" fill="#2ecc71"></text>
              <text id="comp-val-r" x="180" y="148" text-anchor="middle" font-size="9" fill="#7b68ee"></text>
              <text id="comp-val-t" x="270" y="148" text-anchor="middle" font-size="9" fill="#e07b54"></text>
              <!-- X labels -->
              <text x="90"  y="164" text-anchor="middle" font-size="9" fill="#8892a4">Vehicle</text>
              <text x="180" y="164" text-anchor="middle" font-size="9" fill="#8892a4">RSU</text>
              <text x="270" y="164" text-anchor="middle" font-size="9" fill="#8892a4">Trusted Authority</text>
            </svg>
          </div>
        </div>
      </div>

      <!-- COMMUNICATION COST -->
      <div class="card">
        <h3>Communication Cost Analysis</h3>
        <div style="display:flex;align-items:center;gap:10px;margin-bottom:14px">
          <span style="font-size:.8rem;color:var(--muted)">Bytes transmitted per entity per operation</span>
          <span id="comm-live-badge" class="tag info" style="margin-left:auto">Waiting…</span>
        </div>
        <div class="row2" style="gap:20px">
          <div>
            <table id="comm-table">
              <tr>
                <th>Entity</th>
                <th>Send (bytes)</th>
                <th>Receive (bytes)</th>
                <th>Total Overhead (bytes)</th>
              </tr>
              <tr><td>Vehicle</td>          <td id="cv-send">—</td><td id="cv-recv">—</td><td id="cv-total">—</td></tr>
              <tr><td>RSU</td>              <td id="cr-send">—</td><td id="cr-recv">—</td><td id="cr-total">—</td></tr>
              <tr><td>Trusted Authority</td><td id="ct-send">—</td><td id="ct-recv">—</td><td id="ct-total">—</td></tr>
            </table>
            <p style="font-size:.72rem;color:var(--muted);margin-top:8px">
              |G| = 64 bytes (EC point) &nbsp;·&nbsp; |Z<sub>q</sub>| = 32 bytes (scalar) &nbsp;·&nbsp; |T| = 4 bytes (timestamp)
            </p>
          </div>
          <div>
            <p style="font-size:.72rem;color:var(--muted);margin-bottom:8px;text-transform:uppercase;letter-spacing:.05em">Overhead (Bytes)</p>
            <svg id="comm-chart" viewBox="0 0 340 180" xmlns="http://www.w3.org/2000/svg" style="width:100%;max-width:380px;display:block">
              <line x1="40" y1="10" x2="40" y2="150" stroke="#2d3354" stroke-width="1"/>
              <line x1="40" y1="150" x2="330" y2="150" stroke="#2d3354" stroke-width="1"/>
              <g id="comm-y-labels" font-size="9" fill="#8892a4"></g>
              <rect id="comm-bar-v" x="60"  y="150" width="60" height="0" fill="#2ecc71" rx="3"/>
              <rect id="comm-bar-r" x="150" y="150" width="60" height="0" fill="#7b68ee" rx="3"/>
              <rect id="comm-bar-t" x="240" y="150" width="60" height="0" fill="#e07b54" rx="3"/>
              <text id="comm-val-v" x="90"  y="148" text-anchor="middle" font-size="9" fill="#2ecc71"></text>
              <text id="comm-val-r" x="180" y="148" text-anchor="middle" font-size="9" fill="#7b68ee"></text>
              <text id="comm-val-t" x="270" y="148" text-anchor="middle" font-size="9" fill="#e07b54"></text>
              <text x="90"  y="164" text-anchor="middle" font-size="9" fill="#8892a4">Vehicle</text>
              <text x="180" y="164" text-anchor="middle" font-size="9" fill="#8892a4">RSU</text>
              <text x="270" y="164" text-anchor="middle" font-size="9" fill="#8892a4">Trusted Authority</text>
            </svg>
          </div>
        </div>
      </div>
    </div>

  </main>
</div>
<div id="toast" class="toast"></div>

<script>
function go(id, el) {
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('nav a').forEach(a => a.classList.remove('active'));
  document.getElementById('page-' + id).classList.add('active');
  el.classList.add('active');
  if (id === 'phase2') loadVehicles();
  if (id === 'phase3') { loadVehicles(); loadSigs(); }
  if (id === 'perf')   refreshPerf();
}

// ── Auto-run Phase 1 on page load ────────────────────────
window.addEventListener('load', async () => {
  const r = await api('/api/phase1','POST');
  if (!r.error) {
    document.getElementById('p1-alpha').textContent  = r.alpha;
    document.getElementById('p1-ppubx').textContent  = r.ppub_x;
    document.getElementById('p1-ppuby').textContent  = r.ppub_y;
    document.getElementById('p1-result').style.display      = 'block';
    document.getElementById('p1-placeholder').style.display = 'none';
    document.getElementById('sys-status').innerHTML = '<span class="tag ok">Initialized</span>';
    toast('Phase 1 auto-initialized ✓');
  }
});

function toast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg; t.className = 'toast show';
  setTimeout(() => t.className = 'toast', 3000);
}

async function api(url, method='GET', body=null) {
  const o = { method, headers: {'Content-Type':'application/json'} };
  if (body) o.body = JSON.stringify(body);
  try { const r = await fetch(url, o); return await r.json(); }
  catch(ex) { return { error: ex.message }; }
}

// ── Phase 1 ─────────────────────────────────────────────
async function runPhase1() {
  const r = await api('/api/phase1','POST');
  if (r.error) { toast('Error: ' + r.error); return; }
  document.getElementById('p1-alpha').textContent  = r.alpha;
  document.getElementById('p1-ppubx').textContent  = r.ppub_x;
  document.getElementById('p1-ppuby').textContent  = r.ppub_y;
  document.getElementById('p1-result').style.display = 'block';
  document.getElementById('p1-placeholder').style.display = 'none';
  document.getElementById('sys-status').innerHTML = '<span class="tag ok">Initialized</span>';
  toast('Phase 1 complete');
}

// ── Phase 2 ─────────────────────────────────────────────
async function reg1() {
  const vid = document.getElementById('reg-vid').value;
  const r = await api('/api/phase2/register','POST',{vehicle_id:vid});
  if (r.error) { toast('Error: ' + r.error); return; }
  toast(vid + ' registered');
  loadVehicles();
}
async function regN() {
  const n = parseInt(document.getElementById('reg-n').value);
  const r = await api('/api/phase2/bulk','POST',{count:n});
  if (r.error) { toast('Error: ' + r.error); return; }
  toast(n + ' vehicles registered');
  loadVehicles();
}
async function loadVehicles() {
  const r = await api('/api/phase2/vehicles');
  const vt = document.getElementById('v-table');
  const sv = document.getElementById('sign-vid');
  if (!r.vehicles || !r.vehicles.length) {
    if (vt) vt.innerHTML = '<p style="color:var(--muted);font-size:.83rem">None yet.</p>';
    return;
  }
  if (vt) {
    let h = '<table><tr><th>Vehicle ID</th><th>PIDi (Pseudonym)</th><th>pski (Partial Private Key)</th></tr>';
    r.vehicles.forEach(v => {
      h += `<tr>
        <td>${v.id}</td>
        <td class="mono">${v.PIDi}</td>
        <td class="mono">${v.pski}</td>
      </tr>`;
    });
    vt.innerHTML = h + '</table>';
  }
  if (sv) {
    sv.innerHTML = '';
    r.vehicles.forEach(v => {
      const o = document.createElement('option');
      o.value = v.id; o.textContent = v.id; sv.appendChild(o);
    });
  }
}

// ── Phase 3 ─────────────────────────────────────────────
async function signMsg() {
  const vid = document.getElementById('sign-vid').value;
  const msg = document.getElementById('sign-msg').value;
  const r = await api('/api/phase3/sign','POST',{vehicle_id:vid,message:msg});
  if (r.error) { toast('Error: ' + r.error); return; }
  const out = document.getElementById('p3-result');
  out.innerHTML = `
    <div class="kv"><div class="k">Vehicle</div><div class="v" style="font-family:sans-serif;font-size:.82rem">${r.vehicle_id}</div></div>
    <div class="kv"><div class="k">PIDi (Pseudonym)</div><div class="v">${r.PIDi}</div></div>
    <div class="kv"><div class="k">ski — Full Private Key</div><div class="v">${r.ski}</div></div>
    <div class="kv"><div class="k">pki — Public Key (x)</div><div class="v">${r.pki_x}</div></div>
    <div class="kv"><div class="k">pki — Public Key (y)</div><div class="v">${r.pki_y}</div></div>
    <div class="kv"><div class="k">Φi — Signature</div><div class="v">${r.Phi}</div></div>
    <div class="kv"><div class="k">Message</div><div class="v" style="font-family:sans-serif;font-size:.82rem">${r.message}</div></div>`;
  toast('Signed ✓'); loadSigs();
}
async function signAll() {
  if (!document.getElementById('sign-vid').options.length) {
    toast('Register vehicles first'); return;
  }
  const r = await api('/api/phase3/signall','POST');
  if (r.error) { toast('Error: ' + r.error); return; }
  const out = document.getElementById('p3-result');
  out.innerHTML = '<span class="tag ok">' + r.signed + ' vehicles signed</span>';
  toast('All signed ✓'); loadSigs();
}
async function loadSigs() {
  const r = await api('/api/phase3/signatures');
  const el = document.getElementById('sig-table');
  if (!el) return;
  if (!r.signatures || !r.signatures.length) {
    el.innerHTML = '<p style="color:var(--muted);font-size:.83rem">None yet.</p>'; return;
  }
  let h = '<table><tr><th>#</th><th>PIDi</th><th>Message</th><th></th></tr>';
  r.signatures.forEach(s => {
    h += `<tr>
      <td>${s.i+1}</td>
      <td class="mono">${s.PIDi}</td>
      <td>${s.msg}</td>
    </tr>`;
  });
  el.innerHTML = h + '</table>';
}

// ── Phase 4 ─────────────────────────────────────────────
function setStep(n, state) {
  document.getElementById('fs'+n).className = 'flow-step ' + state;
}
function resetSteps() {
  [1,2,3,4].forEach(n => document.getElementById('fs'+n).className = 'flow-step');
  document.getElementById('p4-result').style.display = 'none';
  document.getElementById('p4-counts').innerHTML = '';
  const tl = document.getElementById('trace-list');
  if (tl) tl.innerHTML = '';
  const bl = document.getElementById('broadcast-list');
  if (bl) bl.innerHTML = '';
}
function delay(ms) { return new Promise(r => setTimeout(r, ms)); }

async function runVerify() {
  resetSteps();
  const tsw = parseInt(document.getElementById('ts-win').value);
  const mal = parseInt(document.getElementById('mal-count').value || 0);

  setStep(1,'active'); await delay(350);
  setStep(2,'active'); await delay(350);
  setStep(3,'active'); await delay(350);
  setStep(4,'active');

  const r = await api('/api/phase4/verify','POST',{
    timestamp_window: tsw,
    malicious_count: mal
  });

  if (r.error) {
    toast('Error: ' + r.error);
    [1,2,3,4].forEach(n => setStep(n,'done-err')); return;
  }

  const hasTraced = r.traced > 0;
  setStep(1, hasTraced ? 'done-err' : 'done-ok');
  setStep(2, hasTraced ? 'done-err' : 'done-ok');
  setStep(3, hasTraced ? 'done-err' : 'done-ok');
  setStep(4, r.decision === 'BROADCAST' ? 'done-ok' : 'done-err');

  const counts = document.getElementById('p4-counts');
  counts.innerHTML =
    `<span class="tag ok">Valid: ${r.valid}</span>
     ${r.traced > 0 ? `<span class="tag err" style="margin-left:4px">Traced: ${r.traced}</span>` : ''}
     <span class="tag info" style="margin-left:4px">Timestamp: ${r.timestamp}</span>
     <span class="tag ${r.decision==='BROADCAST'?'ok':'err'}" style="margin-left:4px">Decision: ${r.decision}</span>`;

  // Broadcast list
  const bl = document.getElementById('broadcast-list');
  if (r.broadcastRecords && r.broadcastRecords.length > 0) {
    let h = '<table><tr><th>Vehicle ID (PIDi)</th><th>Message</th><th>ID Status</th></tr>';
    r.broadcastRecords.forEach(b => {
      h += `<tr>
        <td class="mono">${b.pid}</td>
        <td>${b.msg}</td>
        <td><span class="tag ok">✓ Valid</span></td>
      </tr>`;
    });
    bl.innerHTML = h + '</table>';
  } else {
    bl.innerHTML = '<p style="color:var(--muted);font-size:.8rem">No valid messages.</p>';
  }

  // Trace list — shows valid vs invalid vehicle IDs
  const tl = document.getElementById('trace-list');
  if (r.traceRecords && r.traceRecords.length > 0) {
    let h = '<table><tr><th>PIDi (Pseudonym)</th><th>Corrupted Message</th><th>ID Status</th><th>Traced To</th></tr>';
    r.traceRecords.forEach(t => {
      const idBadge = t.validId
        ? `<span class="tag warn">⚠ Valid ID</span>`
        : `<span class="tag err">✗ Invalid ID</span>`;
      const traced = t.validId
        ? `<span style="color:var(--yellow);font-weight:600">${t.tracedTo}</span>`
        : `<span style="color:var(--red);font-size:.78rem">${t.tracedTo}</span>`;
      h += `<tr>
        <td class="mono">${t.pid}</td>
        <td style="font-size:.78rem">${t.msg}</td>
        <td>${idBadge}</td>
        <td>${traced}</td>
      </tr>`;
    });
    tl.innerHTML = h + '</table>';
  } else {
    tl.innerHTML = '<p style="color:var(--muted);font-size:.8rem">No malicious signatures detected.</p>';
  }

  document.getElementById('p4-result').style.display = 'block';
  toast(r.decision === 'BROADCAST' ? 'All valid — broadcast ✓' : `${r.traced} malicious traced`);
}

// ── Performance Analysis ─────────────────────────────────
// Operation costs (ms)
const Tm = 0.85, Th = 0.12, Ta = 0.07;
// EC point / scalar sizes (bytes)
const G_B = 64, Zq_B = 32, T_B = 4;

// Compute costs per entity based on live dashboard state
function computePerfData(dash) {
  const n = Math.max(parseInt(dash.signatures) || 1, 1);

  // ── Computational Cost ──
  // Vehicle: sign = 2Tm + 2Th (key-gen + nonce mul + 2 hashes)
  const v_tm = 2, v_th = 2, v_ta = 0;
  const v_total = +(v_tm*Tm + v_th*Th + v_ta*Ta).toFixed(4);

  // RSU: batch verify = (n+1)Tm + n*Ta + n*Th
  const r_tm = n+1, r_th = n, r_ta = n;
  const r_total = +(r_tm*Tm + r_th*Th + r_ta*Ta).toFixed(4);

  // TA: registration = 2Tm + 3Th (alphaSi, ri*G, Xi*Ppub + 3 hashes)
  const t_tm = 2, t_th = 3, t_ta = 1;
  const t_total = +(t_tm*Tm + t_th*Th + t_ta*Ta).toFixed(4);

  // ── Communication Cost (bytes) ──
  // Vehicle → TA: {QIDi(Zq), Si(G)} = Zq+G = 96 bytes (send)
  // TA → Vehicle: {PIDi(Zq), Ti(T), pski(Zq), Ri(G)} = Zq+T+Zq+G = 132 bytes (recv)
  const cv_send = Zq_B + G_B;           // 96
  const cv_recv = Zq_B + T_B + Zq_B + G_B; // 132
  const cv_total = cv_send + cv_recv;   // 228

  // RSU: receives n signatures {Wi(G), Phi(Zq), PIDi(Zq), pki(G), Ti(T)} × n
  //      = n*(G+Zq+Zq+G+T) = n*196 bytes recv; broadcasts valid subset
  const sig_bytes = G_B + Zq_B + Zq_B + G_B + T_B; // 196 per sig
  const cr_recv = n * sig_bytes;
  const cr_send = Math.max(parseInt(dash.broadcast)||0, 1) * sig_bytes;
  const cr_total = cr_recv + cr_send;

  // TA: receives registration requests, sends back responses
  const ct_recv = (parseInt(dash.vehicles)||1) * (Zq_B + G_B);     // QIDi+Si
  const ct_send = (parseInt(dash.vehicles)||1) * (Zq_B + T_B + Zq_B + G_B); // resp
  const ct_total = ct_recv + ct_send;

  return {
    comp: {
      v: {tm:v_tm, th:v_th, ta:v_ta, total:v_total},
      r: {tm:r_tm, th:r_th, ta:r_ta, total:r_total},
      t: {tm:t_tm, th:t_th, ta:t_ta, total:t_total}
    },
    comm: {
      v: {send:cv_send, recv:cv_recv, total:cv_total},
      r: {send:cr_send, recv:cr_recv, total:cr_total},
      t: {send:ct_send, recv:ct_recv, total:ct_total}
    }
  };
}

function drawBar(chartId, valVId, valRId, valTId, barVId, barRId, barTId, yLabelsId,
                 vVal, rVal, tVal, unit) {
  const maxV   = Math.max(vVal, rVal, tVal, 0.001);
  const chartH = 140; // px height of chart area (y=10 to y=150)

  function barH(v) { return Math.round((v / maxV) * chartH); }

  const bh_v = barH(vVal), bh_r = barH(rVal), bh_t = barH(tVal);

  document.getElementById(barVId).setAttribute('y',      150 - bh_v);
  document.getElementById(barVId).setAttribute('height', bh_v);
  document.getElementById(barRId).setAttribute('y',      150 - bh_r);
  document.getElementById(barRId).setAttribute('height', bh_r);
  document.getElementById(barTId).setAttribute('y',      150 - bh_t);
  document.getElementById(barTId).setAttribute('height', bh_t);

  document.getElementById(valVId).setAttribute('y', Math.max(150 - bh_v - 3, 12));
  document.getElementById(valRId).setAttribute('y', Math.max(150 - bh_r - 3, 12));
  document.getElementById(valTId).setAttribute('y', Math.max(150 - bh_t - 3, 12));
  document.getElementById(valVId).textContent = vVal;
  document.getElementById(valRId).textContent = rVal;
  document.getElementById(valTId).textContent = tVal;

  // Y-axis grid lines (4 ticks)
  const yg = document.getElementById(yLabelsId);
  yg.innerHTML = '';
  for (let i = 0; i <= 4; i++) {
    const val  = (maxV * i / 4).toFixed(unit === 'ms' ? 2 : 0);
    const yPos = 150 - (chartH * i / 4);
    yg.innerHTML += `<text x="36" y="${yPos+3}" text-anchor="end">${val}</text>
      <line x1="40" y1="${yPos}" x2="330" y2="${yPos}" stroke="#1e2240" stroke-width="0.5"/>`;
  }
}

async function refreshPerf() {
  const dash = await api('/api/dashboard');
  if (dash.error) return;

  const d = computePerfData(dash);
  const n = Math.max(parseInt(dash.signatures)||1, 1);
  const now = new Date().toLocaleTimeString();

  // Update computational cost table
  document.getElementById('v-tm').textContent    = d.comp.v.tm;
  document.getElementById('v-th').textContent    = d.comp.v.th;
  document.getElementById('v-ta').textContent    = d.comp.v.ta;
  document.getElementById('v-total').textContent = d.comp.v.total + ' ms';
  document.getElementById('r-tm').textContent    = d.comp.r.tm;
  document.getElementById('r-th').textContent    = d.comp.r.th;
  document.getElementById('r-ta').textContent    = d.comp.r.ta;
  document.getElementById('r-total').textContent = d.comp.r.total + ' ms';
  document.getElementById('t-tm').textContent    = d.comp.t.tm;
  document.getElementById('t-th').textContent    = d.comp.t.th;
  document.getElementById('t-ta').textContent    = d.comp.t.ta;
  document.getElementById('t-total').textContent = d.comp.t.total + ' ms';
  document.getElementById('comp-live-badge').textContent = 'Updated ' + now;

  // Draw computational cost chart
  drawBar('comp-chart','comp-val-v','comp-val-r','comp-val-t',
          'comp-bar-v','comp-bar-r','comp-bar-t','comp-y-labels',
          d.comp.v.total, d.comp.r.total, d.comp.t.total, 'ms');

  // Update communication cost table
  document.getElementById('cv-send').textContent  = d.comm.v.send + ' B';
  document.getElementById('cv-recv').textContent  = d.comm.v.recv + ' B';
  document.getElementById('cv-total').textContent = d.comm.v.total + ' B';
  document.getElementById('cr-send').textContent  = d.comm.r.send + ' B';
  document.getElementById('cr-recv').textContent  = d.comm.r.recv + ' B';
  document.getElementById('cr-total').textContent = d.comm.r.total + ' B';
  document.getElementById('ct-send').textContent  = d.comm.t.send + ' B';
  document.getElementById('ct-recv').textContent  = d.comm.t.recv + ' B';
  document.getElementById('ct-total').textContent = d.comm.t.total + ' B';
  document.getElementById('comm-live-badge').textContent = 'n=' + n + ' · Updated ' + now;

  // Draw communication cost chart
  drawBar('comm-chart','comm-val-v','comm-val-r','comm-val-t',
          'comm-bar-v','comm-bar-r','comm-bar-t','comm-y-labels',
          d.comm.v.total, d.comm.r.total, d.comm.t.total, 'bytes');
}

// Auto-refresh performance every 5s when on perf page
setInterval(() => {
  if (document.getElementById('page-perf').classList.contains('active')) refreshPerf();
}, 5000);
</script>
</body>
</html>
""";
}
