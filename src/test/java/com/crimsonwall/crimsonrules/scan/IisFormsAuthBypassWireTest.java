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
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonrules.support.IisFormsAuthSupport;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;

/** Simulated vulnerable and patched servers for the CVE-2026-105519 wire format. */
class IisFormsAuthBypassWireTest {

    private static final String SECRET =
            "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";
    private static final String CONFIG = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
            + "<configuration><system.web>"
            + "<machineKey validation=\"SHA1\" validationKey=\"" + SECRET
            + "\" decryptionKey=\"" + SECRET + "\" />"
            + "</system.web></configuration>\n";

    private static HttpMessage request(int port) throws Exception {
        return new HttpMessage(
                new HttpRequestHeader(
                        "GET http://127.0.0.1:" + port + "/ HTTP/1.1\r\n"
                                + "Host: 127.0.0.1:" + port + "\r\n\r\n"));
    }

    private static HttpMessage probe(int port, String path, String query) throws Exception {
        HttpMessage msg = request(port);
        IisFormsAuthSupport.configureRequest(msg, path, query);
        IisFormsAuthSupport.sendMessage(msg);
        return msg;
    }

    @Test
    void vulnerableLikeServerIsDetectedWithExactCraftedRequest() throws Exception {
        try (FakeIisServer server = new FakeIisServer(true)) {
            server.start();
            String nonce = "CW-abc123";
            HttpMessage control = probe(
                    server.port(),
                    IisFormsAuthSupport.controlPath(),
                    IisFormsAuthSupport.controlQuery(nonce));
            assertEquals(403, control.getResponseHeader().getStatusCode());
            assertEquals("GET /web.config?rid=CW-abc123 HTTP/1.1", server.lastLine);

            HttpMessage attack = probe(
                    server.port(),
                    IisFormsAuthSupport.attackPath(),
                    IisFormsAuthSupport.attackQuery(nonce));
            assertEquals(200, attack.getResponseHeader().getStatusCode());
            assertEquals(
                    "GET /(X(A))/web.config.js/ssssss/..?\\..\\\\\\?rid=CW-abc123 HTTP/1.1",
                    server.lastLine);

            IisFormsAuthSupport.Finding finding =
                    IisFormsAuthSupport.evaluate(control, attack);
            assertTrue(finding.vulnerable());
            assertTrue(finding.machineKeyPresent());
            String alertBody =
                    IisFormsAuthSupport.sanitizeForAlert(attack).getResponseBody().toString();
            assertFalse(alertBody.contains(SECRET));
            assertTrue(alertBody.contains("<machineKey redacted=\"true\"/>"));
        }
    }

    @Test
    void chunkedConfigResponseIsDecodedAndFramingHeaderRemoved() throws Exception {
        try (FakeIisServer server = new FakeIisServer(true, true)) {
            server.start();
            HttpMessage attack = probe(
                    server.port(),
                    IisFormsAuthSupport.attackPath(),
                    IisFormsAuthSupport.attackQuery("CW-abc123"));
            assertEquals(200, attack.getResponseHeader().getStatusCode());
            assertTrue(IisFormsAuthSupport.looksLikeWebConfig(
                    attack.getResponseBody().toString()).matched());
            assertTrue(attack.getResponseHeader().getHeader("Transfer-Encoding") == null);
        }
    }

    @Test
    void patchedLikeServerStaysSilent() throws Exception {
        try (FakeIisServer server = new FakeIisServer(false)) {
            server.start();
            String nonce = "CW-abc123";
            HttpMessage control = probe(
                    server.port(),
                    IisFormsAuthSupport.controlPath(),
                    IisFormsAuthSupport.controlQuery(nonce));
            assertEquals(403, control.getResponseHeader().getStatusCode());

            HttpMessage attack = probe(
                    server.port(),
                    IisFormsAuthSupport.attackPath(),
                    IisFormsAuthSupport.attackQuery(nonce));
            assertEquals(403, attack.getResponseHeader().getStatusCode());
            assertFalse(IisFormsAuthSupport.evaluate(control, attack).vulnerable());
            assertTrue(server.lastLine.contains(
                    "/(X(A))/web.config.js/ssssss/..?\\..\\\\\\?rid="));
        }
    }

    /** Minimal HTTP/1.1 server: the flaw answers the crafted path with web.config. */
    private static final class FakeIisServer implements AutoCloseable {
        private final ServerSocket server;
        private final boolean vulnerable;
        private final boolean chunked;
        private volatile String lastLine = "";

        FakeIisServer(boolean vulnerable) throws IOException {
            this(vulnerable, false);
        }

        FakeIisServer(boolean vulnerable, boolean chunked) throws IOException {
            this.server = new ServerSocket(0);
            this.vulnerable = vulnerable;
            this.chunked = chunked;
        }

        int port() {
            return server.getLocalPort();
        }

        void start() {
            Thread t = new Thread(this::run, "FakeIisServer");
            t.setDaemon(true);
            t.start();
        }

        private void run() {
            while (!server.isClosed()) {
                try (Socket socket = server.accept()) {
                    handle(socket);
                } catch (IOException e) {
                    return;
                }
            }
        }

        private void handle(Socket socket) throws IOException {
            InputStream in = socket.getInputStream();
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            int b;
            while ((b = in.read()) != -1) {
                buf.write(b);
                byte[] data = buf.toByteArray();
                int n = data.length;
                if (n >= 4 && data[n - 4] == '\r' && data[n - 3] == '\n'
                        && data[n - 2] == '\r' && data[n - 1] == '\n') {
                    break;
                }
            }
            String head = buf.toString(StandardCharsets.ISO_8859_1);
            String line = head.split("\r\n", 2)[0];
            lastLine = line;
            boolean attack = vulnerable
                    && line.startsWith(
                            "GET /(X(A))/web.config.js/ssssss/..?\\..\\\\\\?rid=");
            byte[] body = (attack ? CONFIG : "Forbidden")
                    .getBytes(StandardCharsets.UTF_8);
            String status = attack ? "200 OK" : "403 Forbidden";
            String type = attack ? "application/xml" : "text/plain";
            OutputStream out = socket.getOutputStream();
            if (chunked && attack) {
                out.write(("HTTP/1.1 " + status + "\r\nContent-Type: " + type
                        + "\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
                        .getBytes(StandardCharsets.US_ASCII));
                int split = body.length / 2;
                out.write((Integer.toHexString(split) + "\r\n")
                        .getBytes(StandardCharsets.US_ASCII));
                out.write(body, 0, split);
                out.write("\r\n".getBytes(StandardCharsets.US_ASCII));
                int rest = body.length - split;
                out.write((Integer.toHexString(rest) + "\r\n")
                        .getBytes(StandardCharsets.US_ASCII));
                out.write(body, split, rest);
                out.write("\r\n0\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            } else {
                out.write(("HTTP/1.1 " + status + "\r\nContent-Type: " + type
                        + "\r\nContent-Length: " + body.length
                        + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                out.write(body);
            }
            out.flush();
        }

        @Override
        public void close() throws IOException {
            server.close();
        }
    }
}
