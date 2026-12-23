import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.collaborator.CollaboratorClient;
import burp.api.montoya.collaborator.CollaboratorPayload;
import burp.api.montoya.collaborator.CollaboratorServer;
import burp.api.montoya.collaborator.Interaction;

import java.io.BufferedReader;
import java.io.FileWriter;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Camty Collaborator bridge: exposes Burp Collaborator client over a tiny
 * localhost HTTP API (java.base only, no jdk.httpserver dependency).
 *
 * Endpoints:
 *   GET /health        -> {"ok":true,"collaborator":true|false}
 *   GET /new           -> {"payload":"...","id":"...","server":"..."}
 *   GET /interactions  -> {"interactions":[...]}
 */
public class CollaboratorBridge implements BurpExtension {
    private static final int DEFAULT_PORT = 8777;
    private static PrintWriter LOG;
    private static volatile CollaboratorClient CLIENT;
    private static volatile String CLIENT_ERROR = "";
    private static volatile MontoyaApi API;

    static {
        try {
            String path = System.getenv("CAMTY_COLLAB_LOG");
            if (path == null || path.trim().isEmpty()) {
                path = "collab_bridge.log";
            }
            LOG = new PrintWriter(new FileWriter(path, true), true);
        } catch (Throwable t) {
            LOG = null;
        }
    }

    private static synchronized void log(String msg) {
        if (LOG != null) {
            LOG.println(msg);
            LOG.flush();
        }
    }

    private static synchronized CollaboratorClient client() {
        if (CLIENT == null && CLIENT_ERROR.isEmpty()) {
            try {
                CLIENT = API.collaborator().createClient();
                log("createClient OK: server=" + (CLIENT.server() == null ? "" : CLIENT.server().address()));
            } catch (Throwable t) {
                CLIENT_ERROR = String.valueOf(t);
                log("createClient FAILED: " + t);
                if (LOG != null) t.printStackTrace(LOG);
            }
        }
        return CLIENT;
    }

    @Override
    public void initialize(MontoyaApi api) {
        API = api;
        log("initialize called");
        int port = DEFAULT_PORT;
        String envPort = System.getenv("CAMTY_COLLAB_PORT");
        if (envPort != null && !envPort.trim().isEmpty()) {
            try {
                port = Integer.parseInt(envPort.trim());
            } catch (NumberFormatException ignored) {
            }
        }
        ServerSocket server;
        try {
            server = new ServerSocket(port, 50, InetAddress.getByName("127.0.0.1"));
        } catch (Throwable e) {
            log("cannot bind port " + port + ": " + e);
            return;
        }
        log("listening on 127.0.0.1:" + port);
        Thread t = new Thread(() -> {
            while (true) {
                try {
                    Socket sock = server.accept();
                    handle(sock);
                } catch (Throwable e) {
                    log("accept/handle error: " + e);
                }
            }
        }, "camty-collab-bridge");
        t.setDaemon(true);
        t.start();
    }

    private static void handle(Socket sock) {
        try (Socket s = sock) {
            s.setSoTimeout(5000);
            BufferedReader in = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8));
            String requestLine = in.readLine();
            if (requestLine == null) return;
            String line;
            while ((line = in.readLine()) != null && !line.isEmpty()) {
                // drain headers
            }
            String path = "/";
            String[] parts = requestLine.split(" ");
            if (parts.length >= 2) path = parts[1];
            int q = path.indexOf('?');
            if (q >= 0) path = path.substring(0, q);
            String body;
            int status = 200;
            try {
                if ("/health".equals(path)) {
                    boolean ok = client() != null;
                    body = "{\"ok\":true,\"collaborator\":" + ok + ",\"error\":" + quote(CLIENT_ERROR) + "}";
                } else if ("/new".equals(path)) {
                    CollaboratorClient c = client();
                    if (c == null) {
                        status = 500;
                        body = "{\"error\":" + quote(CLIENT_ERROR) + "}";
                    } else {
                        CollaboratorPayload payload = c.generatePayload();
                        CollaboratorServer srv = c.server();
                        body = "{\"payload\":" + quote(payload.toString())
                                + ",\"id\":" + quote(payload.id().toString())
                                + ",\"server\":" + quote(srv == null ? "" : srv.address())
                                + ",\"secret_key\":" + quote(String.valueOf(c.getSecretKey())) + "}";
                        log("new payload: " + payload);
                    }
                } else if ("/interactions".equals(path)) {
                    CollaboratorClient c = client();
                    if (c == null) {
                        status = 500;
                        body = "{\"error\":" + quote(CLIENT_ERROR) + "}";
                    } else {
                        body = interactionsJson(c);
                    }
                } else {
                    status = 404;
                    body = "{\"error\":\"not found\"}";
                }
            } catch (Throwable e) {
                status = 500;
                body = "{\"error\":" + quote(String.valueOf(e)) + "}";
                log("handler error: " + e);
            }
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            String header = "HTTP/1.1 " + status + " OK\r\n"
                    + "Content-Type: application/json; charset=utf-8\r\n"
                    + "Content-Length: " + bytes.length + "\r\n"
                    + "Connection: close\r\n\r\n";
            OutputStream out = s.getOutputStream();
            out.write(header.getBytes(StandardCharsets.ISO_8859_1));
            out.write(bytes);
            out.flush();
        } catch (Throwable e) {
            log("socket error: " + e);
        }
    }

    private static String interactionsJson(CollaboratorClient c) {
        List<Interaction> interactions = c.getAllInteractions();
        StringBuilder sb = new StringBuilder("{\"interactions\":[");
        boolean first = true;
        for (Interaction it : interactions) {
            if (!first) sb.append(',');
            first = false;
            sb.append('{');
            sb.append("\"id\":").append(quote(it.id().toString()));
            sb.append(",\"type\":").append(quote(String.valueOf(it.type())));
            sb.append(",\"client_ip\":").append(quote(it.clientIp() == null ? "" : it.clientIp().getHostAddress()));
            sb.append(",\"client_port\":").append(it.clientPort());
            sb.append(",\"timestamp\":").append(quote(it.timeStamp() == null ? "" : it.timeStamp().toString()));
            sb.append(",\"custom_data\":").append(quote(it.customData().orElse("")));
            if (it.dnsDetails().isPresent()) {
                sb.append(",\"dns\":{");
                sb.append("\"query_type\":").append(quote(String.valueOf(it.dnsDetails().get().queryType())));
                sb.append(",\"query\":").append(quote(new String(it.dnsDetails().get().query().getBytes(), StandardCharsets.ISO_8859_1)));
                sb.append('}');
            }
            if (it.httpDetails().isPresent()) {
                var http = it.httpDetails().get();
                var req = http.requestResponse().request();
                var resp = http.requestResponse().response();
                sb.append(",\"http\":{");
                sb.append("\"protocol\":").append(quote(String.valueOf(http.protocol())));
                sb.append(",\"request\":").append(quote(String.valueOf(req)));
                sb.append(",\"request_body\":").append(quote(req == null ? "" : req.bodyToString()));
                sb.append(",\"response\":").append(quote(String.valueOf(resp)));
                sb.append(",\"response_body\":").append(quote(resp == null ? "" : resp.bodyToString()));
                sb.append('}');
            }
            if (it.smtpDetails().isPresent()) {
                sb.append(",\"smtp\":{");
                sb.append("\"protocol\":").append(quote(String.valueOf(it.smtpDetails().get().protocol())));
                sb.append(",\"conversation\":").append(quote(it.smtpDetails().get().conversation()));
                sb.append('}');
            }
            sb.append('}');
        }
        sb.append("]}");
        return sb.toString();
    }

    private static String quote(String s) {
        if (s == null) return "\"\"";
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append('"');
        return sb.toString();
    }
}
