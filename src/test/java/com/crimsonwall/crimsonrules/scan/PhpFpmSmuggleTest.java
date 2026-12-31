/*
 * CrimsonRules - Additional Active Scan Rules for ZAP.
 *
 * Renico Koen / Crimson Wall / 2026
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.crimsonwall.crimsonrules.scan;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.crimsonwall.crimsonrules.config.CrimsonRulesConfig;
import com.crimsonwall.crimsonrules.support.Diagnostics;
import com.crimsonwall.crimsonrules.support.PhpFpmSmuggleSupport;
import com.crimsonwall.crimsonrules.support.RawHttpProbe;
import com.crimsonwall.crimsonrules.support.RequestBudget;
import com.crimsonwall.crimsonrules.support.Seen;
import com.crimsonwall.crimsonrules.support.TlsProbe;
import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.HostProcess;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;

/** Tests for rule 60577. All servers are local fakes. */
class PhpFpmSmuggleTest {

    private enum Mode {
        VULNERABLE,
        PATCHED,
        LATE_WIN,
        CONTROL_ALSO_CONTAMINATED,
        BASELINE_404
    }

    private static final String PATH = "/api/status";

    private final List<Alert> alerts = new ArrayList<>();
    private final List<String> requests = new CopyOnWriteArrayList<>();
    private final AtomicInteger poisonCount = new AtomicInteger();
    private final AtomicInteger connectCount = new AtomicInteger();
    private HostProcess parent;
    private ServerSocket server;
    private Mode mode = Mode.VULNERABLE;
    private volatile boolean proxyMode;

    @BeforeEach
    void setUp() {
        Seen.clear();
        RequestBudget.clear();
        Diagnostics.reset();
        poisonCount.set(0);
        connectCount.set(0);
        proxyMode = false;
        mode = Mode.VULNERABLE;
        CrimsonRulesConfig.ALLOW_UPLOAD_PROBES.set(true);
        parent =
                mock(
                        HostProcess.class,
                        invocation -> {
                            if ("alertFound".equals(invocation.getMethod().getName())) {
                                alerts.add(invocation.getArgument(0));
                            }
                            return org.mockito.Answers.RETURNS_DEFAULTS.answer(invocation);
                        });
    }

    @AfterEach
    void tearDown() throws IOException {
        CrimsonRulesConfig.ALLOW_UPLOAD_PROBES.set(false);
        if (server != null) {
            server.close();
        }
        Seen.clear();
        RequestBudget.clear();
        Diagnostics.reset();
    }

    // ---- Payload builders ----

    @Test
    void poisonedBodyStopsAtTheFillUnitAndHoldsOnlyAHarmlessFastCgiRequest() {
        String boundary = PhpFpmSmuggleSupport.randomBoundary();
        String script = PhpFpmSmuggleSupport.randomScriptPath();
        byte[] forged = PhpFpmSmuggleSupport.forgedRequest(1, script);
        byte[] body = PhpFpmSmuggleSupport.poisonedBody(boundary, script);
        assertEquals(PhpFpmSmuggleSupport.FILL_UNIT + forged.length, body.length);
        byte[] offsetHeader = java.util.Arrays.copyOfRange(body, 5120, 5128);
        assertEquals(
                "0101000100080000",
                java.util.HexFormat.of().formatHex(offsetHeader));
        String expected = "--" + boundary + "\r\nContent-Disposition: form-data\r\n\r\n";
        String prefix = new String(body, 0, expected.length(), StandardCharsets.ISO_8859_1);
        assertEquals(expected, prefix);
        assertTrue(PhpFpmSmuggleSupport.containsAscii(body, script));
        for (String forbidden :
                List.of(
                        "PHP_ADMIN_VALUE",
                        "PHP_VALUE",
                        "allow_url_include",
                        "auto_prepend_file",
                        "<?php",
                        "Guzzle",
                        "Monolog")) {
            assertFalse(
                    PhpFpmSmuggleSupport.containsAscii(body, forbidden),
                    "forbidden marker " + forbidden);
        }
    }

    @Test
    void controlBodyIsWellFormedAndCarriesTheSameBytes() {
        String boundary = PhpFpmSmuggleSupport.randomBoundary();
        String script = PhpFpmSmuggleSupport.randomScriptPath();
        byte[] forged = PhpFpmSmuggleSupport.forgedRequest(1, script);
        byte[] body = PhpFpmSmuggleSupport.controlBody(boundary, script);
        String text = new String(body, StandardCharsets.ISO_8859_1);
        assertTrue(
                text.startsWith(
                        "--"
                                + boundary
                                + "\r\nContent-Disposition: form-data; name=\"f\"; filename=\"crimson.bin\"\r\n"));
        assertTrue(text.endsWith("\r\n--" + boundary + "--\r\n"));
        assertTrue(PhpFpmSmuggleSupport.containsAscii(body, script));
        // The forged request is inside the file value, so it does not start with the BEGIN header.
        assertTrue(
                PhpFpmSmuggleSupport.containsAscii(
                        body, new String(forged, 0, 8, StandardCharsets.ISO_8859_1)));
        assertTrue(body.length < PhpFpmSmuggleSupport.FILL_UNIT);
        assertTrue(forged.length > 16);
    }

    @Test
    void httpRequestRejectsFramingInjection() {
        byte[] get =
                PhpFpmSmuggleSupport.httpRequest(
                        "GET", PATH, "example.com", null, null);
        String text = new String(get, StandardCharsets.ISO_8859_1);
        assertTrue(text.startsWith("GET /api/status HTTP/1.1\r\nHost: example.com\r\n"));
        assertFalse(text.contains("Content-Length"));
        byte[] post =
                PhpFpmSmuggleSupport.httpRequest(
                        "POST",
                        PATH,
                        "example.com",
                        Map.of("Content-Type", "multipart/form-data; boundary=b"),
                        new byte[] {1, 2, 3});
        String postText = new String(post, StandardCharsets.ISO_8859_1);
        assertTrue(postText.contains("Content-Length: 3\r\n"));
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        PhpFpmSmuggleSupport.httpRequest(
                                "GET", "/bad target", "example.com", null, null));
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        PhpFpmSmuggleSupport.httpRequest(
                                "GET", "/ok", "example.com\r\nX: y", null, null));
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        PhpFpmSmuggleSupport.httpRequest(
                                "GET", PATH, "example.com", Map.of("X", "a\r\nb"), null));
    }

    @Test
    void responseMatchingNeedsTheForged404() {
        assertTrue(
                PhpFpmSmuggleSupport.isForgedResponse(
                        response(404, "File not found.\n")));
        assertFalse(PhpFpmSmuggleSupport.isForgedResponse(response(200, "File not found.\n")));
        assertFalse(PhpFpmSmuggleSupport.isForgedResponse(response(404, "something else")));
        assertFalse(PhpFpmSmuggleSupport.isForgedResponse(null));
        assertTrue(PhpFpmSmuggleSupport.isUsableBaseline(response(200, "ok")));
        assertTrue(PhpFpmSmuggleSupport.isUsableBaseline(response(401, "login")));
        assertFalse(PhpFpmSmuggleSupport.isUsableBaseline(response(500, "error")));
        assertFalse(PhpFpmSmuggleSupport.isUsableBaseline(response(404, "File not found.")));
    }

    // ---- HTTP response parser ----

    private static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.ISO_8859_1);
    }

    @Test
    void parserReadsTwoPipelinedResponses() throws IOException {
        byte[] input =
                ascii(
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                                + "HTTP/1.1 404 Not Found\r\nContent-Length: 16\r\n\r\nFile not found.\n");
        InputStream in = new BufferedInputStream(new ByteArrayInputStream(input));
        RawHttpProbe.Response first = RawHttpProbe.readResponse(in);
        RawHttpProbe.Response second = RawHttpProbe.readResponse(in);
        assertEquals(200, first.status());
        assertEquals("ok", first.bodyText());
        assertEquals(404, second.status());
        assertTrue(PhpFpmSmuggleSupport.isForgedResponse(second));
        assertNull(RawHttpProbe.readResponse(in));
    }

    @Test
    void parserReadsChunkedInterimAndCloseDelimitedAnswers() throws IOException {
        String chunked =
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                        + "5\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: y\r\n\r\n";
        RawHttpProbe.Response answer =
                RawHttpProbe.readResponse(new BufferedInputStream(new ByteArrayInputStream(ascii(chunked))));
        assertEquals("hello world", answer.bodyText());

        String interim =
                "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        RawHttpProbe.Response afterInterim =
                RawHttpProbe.readResponse(new BufferedInputStream(new ByteArrayInputStream(ascii(interim))));
        assertEquals(200, afterInterim.status());

        String eof = "HTTP/1.0 200 OK\r\n\r\nabc";
        assertEquals(
                "abc",
                RawHttpProbe.readResponse(new BufferedInputStream(new ByteArrayInputStream(ascii(eof))))
                        .bodyText());

        assertThrows(
                IOException.class,
                () ->
                        RawHttpProbe.readResponse(
                                new BufferedInputStream(
                                        new ByteArrayInputStream(ascii("not http\r\n\r\n")))));
    }

    // ---- Rule with a fake server ----

    private static RawHttpProbe.Response response(int status, String body) {
        return new RawHttpProbe.Response(
                status, body.getBytes(StandardCharsets.UTF_8), Map.of());
    }

    private int serve(Mode serverMode) throws IOException {
        mode = serverMode;
        server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        Thread thread =
                new Thread(
                        () -> {
                            while (!server.isClosed()) {
                                try {
                                    Socket client = server.accept();
                                    Thread worker = new Thread(() -> handle(client));
                                    worker.setDaemon(true);
                                    worker.start();
                                } catch (IOException e) {
                                    return;
                                }
                            }
                        });
        thread.setDaemon(true);
        thread.start();
        return server.getLocalPort();
    }

    private void handle(Socket socket) {
        try (Socket client = socket) {
            client.setSoTimeout(5000);
            BufferedInputStream in = new BufferedInputStream(client.getInputStream());
            OutputStream out = client.getOutputStream();
            String firstLine = readLine(in);
            if (firstLine == null) {
                return;
            }
            if (firstLine.startsWith("CONNECT ")) {
                connectCount.incrementAndGet();
                requests.add(firstLine);
                String line;
                while ((line = readLine(in)) != null && !line.isEmpty()) {
                    // Skip the CONNECT headers.
                }
                out.write(
                        ascii(
                                proxyMode
                                        ? "HTTP/1.1 200 Connection established\r\n\r\n"
                                        : "HTTP/1.1 502 Bad Gateway\r\n\r\n"));
                out.flush();
                if (!proxyMode) {
                    return;
                }
                firstLine = readLine(in);
                if (firstLine == null) {
                    return;
                }
            }
            boolean pending = false;
            while (firstLine != null) {
                String[] parts = firstLine.split(" ");
                String method = parts.length > 0 ? parts[0] : "";
                String target = parts.length > 1 ? parts[1] : "";
                int contentLength = 0;
                String line;
                while ((line = readLine(in)) != null && !line.isEmpty()) {
                    int colon = line.indexOf(':');
                    if (colon > 0
                            && line.substring(0, colon).trim().equalsIgnoreCase("Content-Length")) {
                        contentLength = Integer.parseInt(line.substring(colon + 1).trim());
                    }
                }
                byte[] body = in.readNBytes(contentLength);
                requests.add(method + " " + target);
                if ("POST".equals(method)) {
                    boolean poison = isPoison(body);
                    if (poison) {
                        int count = poisonCount.incrementAndGet();
                        boolean forged =
                                mode == Mode.VULNERABLE
                                        || mode == Mode.CONTROL_ALSO_CONTAMINATED
                                        || (mode == Mode.LATE_WIN && count >= 2);
                        pending = forged;
                    } else if (mode == Mode.CONTROL_ALSO_CONTAMINATED) {
                        pending = true;
                    }
                    writeResponse(out, 200, "OK", "ok");
                } else if (mode == Mode.BASELINE_404) {
                    writeResponse(out, 404, "Not Found", "File not found.\n");
                } else if (pending) {
                    pending = false;
                    writeResponse(out, 404, "Not Found", "File not found.\n");
                } else {
                    writeResponse(out, 200, "OK", "{\"status\":\"ok\"}");
                }
                firstLine = readLine(in);
            }
        } catch (IOException e) {
            // The rule closed the connection or sent no more requests.
        }
    }

    // True when the body holds the forged BEGIN_REQUEST header exactly at byte 5120.
    private static boolean isPoison(byte[] body) {
        return body.length >= PhpFpmSmuggleSupport.FILL_UNIT + 8
                && body[5120] == 1
                && body[5121] == 1
                && body[5122] == 0
                && body[5123] == 1
                && body[5124] == 0
                && body[5125] == 8
                && body[5126] == 0
                && body[5127] == 0;
    }

    private static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream line = new ByteArrayOutputStream();
        while (true) {
            int next = in.read();
            if (next < 0) {
                if (line.size() == 0) {
                    return null;
                }
                break;
            }
            if (next == '\n') {
                break;
            }
            line.write(next);
        }
        byte[] bytes = line.toByteArray();
        int length = bytes.length;
        if (length > 0 && bytes[length - 1] == '\r') {
            length--;
        }
        return new String(bytes, 0, length, StandardCharsets.ISO_8859_1);
    }

    private static void writeResponse(OutputStream out, int status, String reason, String body)
            throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        String head =
                "HTTP/1.1 "
                        + status
                        + " "
                        + reason
                        + "\r\nContent-Type: text/plain\r\nContent-Length: "
                        + bytes.length
                        + "\r\nConnection: keep-alive\r\n\r\n";
        out.write(ascii(head));
        out.write(bytes);
        out.flush();
    }

    private PhpFpmSmuggleRule rule(String urlHost, int port, TlsProbe.Route route) throws Exception {
        PhpFpmSmuggleRule rule =
                new PhpFpmSmuggleRule() {
                    @Override
                    protected TlsProbe.Route route(String host) {
                        return route;
                    }
                };
        rule.init(
                new HttpMessage(
                        new HttpRequestHeader(
                                "GET http://" + urlHost + ":" + port + PATH + " HTTP/1.1")),
                parent);
        return rule;
    }

    private PhpFpmSmuggleRule directRule(int port) throws Exception {
        return rule("127.0.0.1", port, TlsProbe.Route.direct(2000));
    }

    @Test
    void vulnerableServerRaisesOneHighAlertAfterACleanControl() throws Exception {
        int port = serve(Mode.VULNERABLE);
        PhpFpmSmuggleRule rule = directRule(port);
        rule.scan();
        rule.scan();
        assertEquals(1, alerts.size());
        Alert alert = alerts.get(0);
        assertEquals(Alert.RISK_HIGH, alert.getRisk());
        assertEquals(Alert.CONFIDENCE_HIGH, alert.getConfidence());
        assertEquals(444, alert.getCweId());
        assertEquals(26, alert.getWascId());
        assertEquals("60577/fastcgi-reuse", alert.getAlertRef());
        assertTrue(alert.getEvidence().contains("404"));
        assertTrue(alert.getTags().containsKey("CVE-2026-129289"));
        // Baseline GET, one poison pair, then the control baseline and one control pair.
        assertEquals(
                List.of(
                        "GET " + PATH,
                        "POST " + PATH,
                        "GET " + PATH,
                        "GET " + PATH,
                        "POST " + PATH,
                        "GET " + PATH),
                requests);
    }

    @Test
    void patchedServerRaisesNoAlertAndStaysSilentOnTheControl() throws Exception {
        int port = serve(Mode.PATCHED);
        directRule(port).scan();
        assertTrue(alerts.isEmpty());
        // Baseline GET plus six poison pairs; no control requests after a clean probe.
        assertEquals(1 + PhpFpmSmuggleRule.MAX_ATTEMPTS * 2, requests.size());
    }

    @Test
    void lostRaceIsRetriedUntilTheFollowUpGetsTheAnswer() throws Exception {
        int port = serve(Mode.LATE_WIN);
        directRule(port).scan();
        assertEquals(1, alerts.size());
        assertTrue(requests.size() >= 8);
    }

    @Test
    void contaminatedControlPreventsTheAlert() throws Exception {
        int port = serve(Mode.CONTROL_ALSO_CONTAMINATED);
        directRule(port).scan();
        assertTrue(alerts.isEmpty());
    }

    @Test
    void forgedLookingBaselineSkipsTheProbe() throws Exception {
        int port = serve(Mode.BASELINE_404);
        directRule(port).scan();
        assertTrue(alerts.isEmpty());
        assertEquals(List.of("GET " + PATH), requests);
    }

    @Test
    void gateOffStopAndEmptyBudgetSendNothing() throws Exception {
        int port = serve(Mode.VULNERABLE);
        CrimsonRulesConfig.ALLOW_UPLOAD_PROBES.set(false);
        directRule(port).scan();
        assertTrue(requests.isEmpty());
        assertTrue(alerts.isEmpty());

        CrimsonRulesConfig.ALLOW_UPLOAD_PROBES.set(true);
        when(parent.isStop()).thenReturn(true);
        directRule(port).scan();
        assertTrue(requests.isEmpty());

        when(parent.isStop()).thenReturn(false);
        Seen.clear();
        RequestBudget.clear();
        int previous = CrimsonRulesConfig.MAX_REQUESTS_PER_HOST.get();
        try {
            CrimsonRulesConfig.MAX_REQUESTS_PER_HOST.set(1);
            directRule(port).scan();
        } finally {
            CrimsonRulesConfig.MAX_REQUESTS_PER_HOST.set(previous);
        }
        // Only the baseline GET fits in a budget of one request.
        assertEquals(List.of("GET " + PATH), requests);
        assertTrue(alerts.isEmpty());
    }

    @Test
    void proxyTunnelCarriesThePipeline() throws Exception {
        proxyMode = true;
        int port = serve(Mode.VULNERABLE);
        // The target host does not resolve. The route sends the connection to the fake proxy.
        PhpFpmSmuggleRule rule =
                rule(
                        "example.test",
                        80,
                        new TlsProbe.Route(
                                "127.0.0.1", port, null, null, "CW-agent", 2000));
        rule.scan();
        assertEquals(1, alerts.size());
        assertTrue(connectCount.get() >= 2);
        assertTrue(requests.get(0).startsWith("CONNECT example.test:80 HTTP/1.1"));
    }

    @Test
    void missingRouteSendsNothing() throws Exception {
        int port = serve(Mode.VULNERABLE);
        rule("127.0.0.1", port, null).scan();
        assertTrue(requests.isEmpty());
        assertTrue(alerts.isEmpty());
    }

    @Test
    void exampleAlertIsComplete() {
        PhpFpmSmuggleRule rule = new PhpFpmSmuggleRule();
        assertNotNull(rule.getExampleAlerts());
        assertEquals(1, rule.getExampleAlerts().size());
        assertEquals("60577/fastcgi-reuse", rule.getExampleAlerts().get(0).getAlertRef());
        assertTrue(rule.getExampleAlerts().get(0).getEvidence().contains("File not found."));
    }
}
