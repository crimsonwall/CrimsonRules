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
import com.crimsonwall.crimsonrules.support.RequestBudget;
import com.crimsonwall.crimsonrules.support.Seen;
import com.crimsonwall.crimsonrules.support.TlsHello;
import com.crimsonwall.crimsonrules.support.TlsProbe;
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
import java.util.Random;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Function;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.HostProcess;
import org.parosproxy.paros.network.ConnectionParam;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;

/** Tests for rule 60576. All servers are local fakes. */
class PostQuantumTlsTest {

    private static final byte[] RETRY =
            java.util.HexFormat.of()
                    .parseHex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C");

    private final List<Alert> alerts = new ArrayList<>();
    private final List<String> requests = new CopyOnWriteArrayList<>();
    private HostProcess parent;
    private ServerSocket server;

    // Records each alert and resets the shared state.
    @BeforeEach
    void setUp() {
        Seen.clear();
        RequestBudget.clear();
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

    // Closes the fake server and clears the shared state.
    @AfterEach
    void tearDown() throws IOException {
        if (server != null) {
            server.close();
        }
        Seen.clear();
        RequestBudget.clear();
    }

    // ---- Fake server messages ----

    private static byte[] record(int type, byte[] data) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(type);
        out.write(3);
        out.write(3);
        out.write(data.length >> 8);
        out.write(data.length);
        out.writeBytes(data);
        return out.toByteArray();
    }

    private static byte[] alert(int level, int description) {
        return record(21, new byte[] {(byte) level, (byte) description});
    }

    // Builds a ServerHello handshake message. A group of 0 adds no key share extension.
    private static byte[] handshake(boolean retry, boolean tls13, int group) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(3);
        body.write(3);
        body.writeBytes(retry ? RETRY : new byte[32]);
        body.write(0);
        body.writeBytes(new byte[] {0x13, 0x01, 0});
        ByteArrayOutputStream ext = new ByteArrayOutputStream();
        if (tls13) {
            ext.writeBytes(new byte[] {0, 43, 0, 2, 3, 4});
        }
        if (group != 0) {
            ext.writeBytes(new byte[] {0, 51, 0, 2, (byte) (group >> 8), (byte) group});
        }
        if (ext.size() > 0) {
            body.write(0);
            body.write(ext.size());
            body.writeBytes(ext.toByteArray());
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(new byte[] {2, 0, 0, (byte) body.size()});
        out.writeBytes(body.toByteArray());
        return out.toByteArray();
    }

    private static TlsHello.Reply read(byte[] data) throws IOException {
        return TlsHello.read(new ByteArrayInputStream(data));
    }

    // ---- Parser ----

    @Test
    void parserReadsTheNormalAnswers() throws IOException {
        TlsHello.Reply ready = read(record(22, handshake(true, true, 0x11EC)));
        assertTrue(ready.selectsPostQuantum());
        assertFalse(ready.refusesPostQuantum());
        assertEquals("TLS 1.3 HelloRetryRequest group 0x11EC", ready.text());
        for (int code : new int[] {40, 70, 71}) {
            assertTrue(read(alert(2, code)).refusesPostQuantum(), "alert " + code);
        }
        TlsHello.Reply old = read(record(22, handshake(false, false, 0)));
        assertTrue(old.refusesPostQuantum());
        assertEquals("TLS 1.2 ServerHello", old.text());
        // A warning about the SNI name comes before the hello.
        ByteArrayOutputStream warned = new ByteArrayOutputStream();
        warned.writeBytes(alert(1, 112));
        warned.writeBytes(record(22, handshake(true, true, 0x001D)));
        assertTrue(read(warned.toByteArray()).isHello());
    }

    @Test
    void parserJoinsAHelloInSmallRecords() throws IOException {
        byte[] message = handshake(true, true, 0x11EB);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (int i = 0; i < message.length; i += 7) {
            out.writeBytes(
                    record(22, java.util.Arrays.copyOfRange(message, i, Math.min(i + 7, message.length))));
        }
        // The parser permits 16 records, so this message needs 8.
        assertTrue(read(out.toByteArray()).selectsPostQuantum());
    }

    @Test
    void parserTreatsOtherAnswersAsNoEvidence() throws IOException {
        List<byte[]> inputs = new ArrayList<>();
        inputs.add(new byte[0]);
        inputs.add("HTTP/1.1 400 Bad Request\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
        inputs.add(alert(2, 80));
        inputs.add(alert(2, 50));
        inputs.add(alert(1, 40));
        inputs.add(alert(1, 0));
        inputs.add(record(23, new byte[] {1, 2}));
        inputs.add(record(21, new byte[] {2}));
        inputs.add(record(22, new byte[] {1, 0, 0, 0}));
        inputs.add(record(22, new byte[] {2, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF}));
        inputs.add(record(22, new byte[] {2, 0, 0, 0}));
        inputs.add(new byte[] {22, 3, 3, (byte) 0xFF, (byte) 0xFF, 1});
        // A TLS 1.3 retry request without the version extension.
        inputs.add(record(22, handshake(true, false, 0x11EC)));
        for (byte[] input : inputs) {
            TlsHello.Reply reply = read(input);
            assertFalse(reply.refusesPostQuantum(), java.util.Arrays.toString(input));
            assertFalse(reply.selectsPostQuantum(), java.util.Arrays.toString(input));
        }
    }

    // Each short copy of a good answer must give no evidence.
    @Test
    void parserRejectsEveryTruncatedHello() throws IOException {
        byte[] good = record(22, handshake(true, true, 0x11EC));
        for (int length = 0; length < good.length; length++) {
            assertEquals(
                    TlsHello.Kind.NONE,
                    read(java.util.Arrays.copyOf(good, length)).kind(),
                    "length " + length);
        }
    }

    @Test
    void parserSurvivesRandomDamage() throws IOException {
        Random random = new Random(60576);
        byte[] good = record(22, handshake(true, true, 0x11EC));
        for (int i = 0; i < 20000; i++) {
            byte[] copy = good.clone();
            for (int change = 0; change <= i % 4; change++) {
                copy[random.nextInt(copy.length)] = (byte) random.nextInt(256);
            }
            assertNotNull(read(copy));
            byte[] noise = new byte[random.nextInt(200)];
            random.nextBytes(noise);
            assertNotNull(read(noise));
        }
    }

    // ---- ClientHello ----

    @Test
    void helloLengthsAgreeAndSniSkipsAddresses() {
        for (byte[] hello :
                List.of(TlsHello.postQuantum("crimsonwall.com"), TlsHello.control("127.0.0.1"))) {
            assertEquals(hello.length - 5, ((hello[3] & 0xFF) << 8) | (hello[4] & 0xFF));
            assertEquals(hello.length - 9, ((hello[7] & 0xFF) << 8) | (hello[8] & 0xFF));
        }
        String named =
                new String(TlsHello.postQuantum("crimsonwall.com"), StandardCharsets.ISO_8859_1);
        assertTrue(named.contains("crimsonwall.com"));
        String address = new String(TlsHello.postQuantum("10.1.2.3"), StandardCharsets.ISO_8859_1);
        assertFalse(address.contains("10.1.2.3"));
    }

    // ---- ZAP connection settings ----

    @Test
    @SuppressWarnings("deprecation")
    void routeFollowsTheZapSettings() {
        ConnectionParam param = mock(ConnectionParam.class);
        when(param.getTimeoutInSecs()).thenReturn(300);
        TlsProbe.Route direct = TlsProbe.route(param, "crimsonwall.com");
        assertNull(direct.proxyHost());
        assertEquals(10_000, direct.timeoutMillis());

        when(param.isUseProxy("crimsonwall.com")).thenReturn(true);
        when(param.getProxyChainName()).thenReturn("proxy.crimsonwall.com");
        when(param.getProxyChainPort()).thenReturn(3128);
        when(param.isUseProxyChainAuth()).thenReturn(true);
        when(param.getProxyChainUserName()).thenReturn("CW-user");
        when(param.getProxyChainPassword()).thenReturn("CW-password");
        TlsProbe.Route proxied = TlsProbe.route(param, "crimsonwall.com");
        assertEquals("proxy.crimsonwall.com", proxied.proxyHost());
        assertFalse(proxied.toString().contains("CW-password"));

        when(param.isUseSocksProxy()).thenReturn(true);
        assertNull(TlsProbe.route(param, "crimsonwall.com"));
        assertNull(TlsProbe.route(null, "crimsonwall.com"));
    }

    // ---- Rule with a fake server ----

    // Starts a server. The script gets each request and gives the answer bytes.
    private int serve(Function<byte[], byte[]> script) throws IOException {
        server = new ServerSocket(0, 20, InetAddress.getLoopbackAddress());
        Thread thread =
                new Thread(
                        () -> {
                            while (!server.isClosed()) {
                                try (Socket socket = server.accept()) {
                                    answer(socket, script);
                                } catch (IOException e) {
                                    // The test closed the server.
                                }
                            }
                        });
        thread.setDaemon(true);
        thread.start();
        return server.getLocalPort();
    }

    // Answers one connection. A CONNECT request can come before the hello.
    private void answer(Socket socket, Function<byte[], byte[]> script) throws IOException {
        socket.setSoTimeout(5000);
        InputStream in = socket.getInputStream();
        OutputStream out = socket.getOutputStream();
        int first = in.read();
        if (first == 'C') {
            StringBuilder head = new StringBuilder("C");
            while (!head.toString().endsWith("\r\n\r\n")) {
                head.append((char) in.read());
            }
            requests.add(head.toString());
            byte[] status = script.apply(head.toString().getBytes(StandardCharsets.US_ASCII));
            out.write(status);
            if (!new String(status, StandardCharsets.US_ASCII).contains(" 200 ")) {
                return;
            }
            first = in.read();
        }
        byte[] header = in.readNBytes(4);
        byte[] body = in.readNBytes(((header[2] & 0xFF) << 8) | (header[3] & 0xFF));
        boolean probe = isPostQuantum(body);
        requests.add(probe ? "pq" : "control");
        out.write(script.apply(body));
        out.flush();
        socket.shutdownOutput();
    }

    // The probe offers the group 0x11EC. The control does not.
    private static boolean isPostQuantum(byte[] hello) {
        return new String(hello, StandardCharsets.ISO_8859_1).contains("\u0011\u00ec\u0011\u00eb");
    }

    // Gives one answer to the probe and another answer to the control.
    private static Function<byte[], byte[]> answers(byte[] probe, byte[] control) {
        return hello -> isPostQuantum(hello) ? probe : control;
    }

    private PostQuantumTlsRule rule(int port, TlsProbe.Route route) throws Exception {
        PostQuantumTlsRule rule =
                new PostQuantumTlsRule() {
                    @Override
                    protected TlsProbe.Route route(String host) {
                        return route;
                    }
                };
        rule.init(
                new HttpMessage(
                        new HttpRequestHeader("GET https://127.0.0.1:" + port + "/ HTTP/1.1")),
                parent);
        return rule;
    }

    private void scan(int port) throws Exception {
        rule(port, TlsProbe.Route.direct(2000)).scan();
    }

    private static final byte[] CLASSICAL = record(22, handshake(true, true, 0x001D));

    @Test
    void refusalWithAWorkingControlRaisesOneLowAlert() throws Exception {
        int port = serve(answers(alert(2, 40), CLASSICAL));
        scan(port);
        scan(port);
        assertEquals(1, alerts.size());
        assertEquals(Alert.RISK_LOW, alerts.get(0).getRisk());
        assertEquals(Alert.CONFIDENCE_MEDIUM, alerts.get(0).getConfidence());
        assertEquals("TLS alert handshake_failure (40)", alerts.get(0).getEvidence());
        // The second scan of the same host and port sends nothing.
        assertEquals(List.of("pq", "control"), requests);
    }

    @Test
    void oldTlsServerRaisesAnAlert() throws Exception {
        byte[] old = record(22, handshake(false, false, 0));
        scan(serve(answers(alert(2, 70), old)));
        assertEquals(1, alerts.size());
    }

    @Test
    void postQuantumServerRaisesNoAlert() throws Exception {
        scan(serve(answers(record(22, handshake(true, true, 0x11EC)), CLASSICAL)));
        assertTrue(alerts.isEmpty());
        assertEquals(List.of("pq"), requests);
    }

    @Test
    void unclearAnswerRaisesNoAlert() throws Exception {
        scan(serve(answers(new byte[] {22, 3, 3}, CLASSICAL)));
        assertTrue(alerts.isEmpty());
        assertEquals(List.of("pq"), requests);
    }

    @Test
    void refusalWithAFailedControlRaisesNoAlert() throws Exception {
        scan(serve(answers(alert(2, 40), alert(2, 40))));
        assertTrue(alerts.isEmpty());
        assertEquals(List.of("pq", "control"), requests);
    }

    @Test
    void silentServerEndsAtTheTimeLimit() throws Exception {
        server = new ServerSocket(0, 5, InetAddress.getLoopbackAddress());
        long start = System.nanoTime();
        rule(server.getLocalPort(), TlsProbe.Route.direct(500)).scan();
        assertTrue(alerts.isEmpty());
        assertTrue(System.nanoTime() - start < 5_000_000_000L);
    }

    @Test
    void slowAnswerEndsAtTheTotalTimeLimit() throws Exception {
        server = new ServerSocket(0, 5, InetAddress.getLoopbackAddress());
        Thread thread =
                new Thread(
                        () -> {
                            byte[] answer = record(22, handshake(true, true, 0x11EC));
                            try (Socket socket = server.accept()) {
                                // Each byte comes before the socket limit ends.
                                for (byte b : answer) {
                                    socket.getOutputStream().write(b);
                                    Thread.sleep(200);
                                }
                            } catch (IOException | InterruptedException e) {
                                // The client closed the connection.
                            }
                        });
        thread.setDaemon(true);
        thread.start();
        int port = server.getLocalPort();
        assertThrows(
                IOException.class,
                () ->
                        TlsProbe.exchange(
                                TlsProbe.Route.direct(600),
                                "127.0.0.1",
                                port,
                                TlsHello.postQuantum("crimsonwall.com")));
    }

    @Test
    void stoppedScanAndEmptyBudgetSendNothing() throws Exception {
        int port = serve(answers(alert(2, 40), CLASSICAL));
        when(parent.isStop()).thenReturn(true);
        scan(port);
        assertTrue(requests.isEmpty());
        when(parent.isStop()).thenReturn(false);
        Seen.clear();
        int previous = CrimsonRulesConfig.MAX_REQUESTS_PER_HOST.get();
        try {
            CrimsonRulesConfig.MAX_REQUESTS_PER_HOST.set(1);
            scan(port);
        } finally {
            CrimsonRulesConfig.MAX_REQUESTS_PER_HOST.set(previous);
        }
        // One request is permitted, so the rule cannot send the control.
        assertEquals(List.of("pq"), requests);
        assertTrue(alerts.isEmpty());
    }

    @Test
    void missingRouteSendsNothing() throws Exception {
        int port = serve(answers(alert(2, 40), CLASSICAL));
        rule(port, null).scan();
        assertTrue(requests.isEmpty());
        assertTrue(alerts.isEmpty());
    }

    // ---- Proxy ----

    // The target port is closed. So each connection must go to the proxy.
    private void scanThroughProxy(int proxyPort, String user) throws Exception {
        rule(
                        1,
                        new TlsProbe.Route(
                                "127.0.0.1", proxyPort, user, "CW-password", "CW-agent", 2000))
                .scan();
    }

    @Test
    void proxyTunnelCarriesBothProbes() throws Exception {
        byte[] ok = "HTTP/1.1 200 Connection established\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        int port =
                serve(
                        data ->
                                data[0] == 'C'
                                        ? ok
                                        : answers(alert(2, 40), CLASSICAL).apply(data));
        scanThroughProxy(port, null);
        assertEquals(1, alerts.size());
        assertTrue(requests.get(0).startsWith("CONNECT 127.0.0.1:1 HTTP/1.1\r\n"));
        assertFalse(requests.get(0).contains("Proxy-Authorization"));
    }

    @Test
    void proxyPasswordGoesOnlyToABasicChallenge() throws Exception {
        byte[] challenge =
                "HTTP/1.1 407 Auth\r\nProxy-Authenticate: Basic realm=\"CW\"\r\n\r\n"
                        .getBytes(StandardCharsets.US_ASCII);
        byte[] ok = "HTTP/1.1 200 OK\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        int port =
                serve(
                        data -> {
                            if (data[0] != 'C') {
                                return answers(alert(2, 40), CLASSICAL).apply(data);
                            }
                            return new String(data, StandardCharsets.US_ASCII)
                                            .contains("Proxy-Authorization: Basic ")
                                    ? ok
                                    : challenge;
                        });
        scanThroughProxy(port, "CW-user");
        assertEquals(1, alerts.size());
        assertFalse(requests.get(0).contains("Proxy-Authorization"));
    }

    @Test
    void proxyErrorRaisesNoAlert() throws Exception {
        int port =
                serve(
                        data ->
                                "HTTP/1.1 502 Bad Gateway\r\n\r\n"
                                        .getBytes(StandardCharsets.US_ASCII));
        scanThroughProxy(port, "CW-user");
        assertTrue(alerts.isEmpty());
        assertEquals(1, requests.size());
        assertFalse(requests.get(0).contains("Proxy-Authorization"));
    }
}
