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
package com.crimsonwall.crimsonrules.support;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * Small HTTP/1.1 client that keeps one TCP connection open across pipelined requests. The TLS probe
 * only sends one handshake per connection. This class does the same for an HTTP exchange that must
 * place a second request on the same connection before the first answer arrives.
 */
public final class RawHttpProbe {

    private static final int MAX_LINE = 16_384;

    /** The largest response body that is kept. The rest is read and discarded to stay aligned. */
    private static final int MAX_BODY = 256 * 1024;

    /** The largest body that is read at all. A bigger answer ends the exchange. */
    private static final long MAX_DRAIN = 8L * 1024 * 1024;

    private static final int MAX_PROXY_HEADER = 8192;

    private RawHttpProbe() {}

    /** One HTTP response. The body is cut to {@link #MAX_BODY} bytes. */
    public record Response(int status, byte[] body, Map<String, String> headers) {

        public String bodyText() {
            int length = body.length;
            for (int i = 0; i < body.length; i++) {
                if (body[i] == 0) {
                    length = i;
                    break;
                }
            }
            return new String(body, 0, length, StandardCharsets.UTF_8);
        }

        /** Gives a header value, with a case-insensitive name. */
        public String header(String name) {
            return headers.get(name.toLowerCase(Locale.ROOT));
        }
    }

    /** One open connection. It carries a buffered input stream, so answers can follow each other. */
    public static final class Session implements Closeable {

        private final Socket socket;
        private final BufferedInputStream in;
        private final OutputStream out;

        private Session(Socket socket) throws IOException {
            this.socket = socket;
            this.in = new BufferedInputStream(socket.getInputStream());
            this.out = socket.getOutputStream();
        }

        public void write(byte[] data) throws IOException {
            out.write(data);
            out.flush();
        }

        /** Reads the next response. Gives null when the other side closed the connection. */
        public Response readResponse() throws IOException {
            return RawHttpProbe.readResponse(in);
        }

        @Override
        public void close() {
            try {
                socket.close();
            } catch (IOException ignored) {
                // The connection is already gone.
            }
        }
    }

    /**
     * Opens a connection to the target, directly or through an HTTP CONNECT tunnel. With {@code
     * tls}, the connection is upgraded to TLS. The certificate is not checked: this probe tests the
     * behaviour of the application server, not the certificate.
     */
    public static Session open(TlsProbe.Route route, String host, int port, boolean tls)
            throws IOException {
        Socket socket = connectTarget(route, host, port);
        boolean ok = false;
        try {
            if (tls) {
                socket = upgrade(socket, host, port, route.timeoutMillis());
            }
            Session session = new Session(socket);
            ok = true;
            return session;
        } finally {
            if (!ok) {
                try {
                    socket.close();
                } catch (IOException ignored) {
                    // Nothing to do.
                }
            }
        }
    }

    private static Socket connectTarget(TlsProbe.Route route, String host, int port)
            throws IOException {
        if (route.proxyHost() == null) {
            return connect(host, port, route.timeoutMillis());
        }
        // A space or a line break in the host must not change the proxy request.
        if (host.chars().anyMatch(c -> c <= ' ' || c == 127)) {
            throw new IOException("The host name is not valid");
        }
        String authority =
                (host.indexOf(':') >= 0 && !host.startsWith("[") ? "[" + host + "]" : host)
                        + ":"
                        + port;
        String credential = null;
        while (true) {
            Socket socket = connect(route.proxyHost(), route.proxyPort(), route.timeoutMillis());
            boolean open = false;
            try {
                StringBuilder request =
                        new StringBuilder("CONNECT " + authority + " HTTP/1.1\r\n")
                                .append("Host: " + authority + "\r\n");
                if (route.userAgent() != null && !route.userAgent().isBlank()) {
                    request.append(
                            "User-Agent: "
                                    + route.userAgent().replaceAll("[\\r\\n]", "")
                                    + "\r\n");
                }
                if (credential != null) {
                    request.append("Proxy-Authorization: Basic " + credential + "\r\n");
                }
                OutputStream out = socket.getOutputStream();
                out.write(request.append("\r\n").toString().getBytes(StandardCharsets.UTF_8));
                out.flush();
                String head = readProxyHead(socket.getInputStream());
                if (head.matches("(?s)HTTP/1\\.[01] 200[ \r].*")) {
                    open = true;
                    return socket;
                }
                // Send the password only when the proxy asks for Basic.
                if (credential == null
                        && route.proxyUser() != null
                        && head.matches("(?s)HTTP/1\\.[01] 407[ \r].*")
                        && head.toLowerCase(Locale.ROOT)
                                .contains("\r\nproxy-authenticate: basic")) {
                    String pair = route.proxyUser() + ":" + route.proxyPassword();
                    credential =
                            java.util.Base64.getEncoder()
                                    .encodeToString(pair.getBytes(StandardCharsets.UTF_8));
                    continue;
                }
                throw new IOException("The proxy did not open a tunnel");
            } finally {
                if (!open) {
                    try {
                        socket.close();
                    } catch (IOException ignored) {
                        // Nothing to do.
                    }
                }
            }
        }
    }

    // Connects without any proxy of the Java runtime.
    private static Socket connect(String host, int port, int timeoutMillis) throws IOException {
        Socket socket = new Socket(Proxy.NO_PROXY);
        boolean open = false;
        try {
            socket.connect(new InetSocketAddress(host, port), timeoutMillis);
            socket.setSoTimeout(timeoutMillis);
            open = true;
            return socket;
        } finally {
            if (!open) {
                try {
                    socket.close();
                } catch (IOException ignored) {
                    // Nothing to do.
                }
            }
        }
    }

    // Reads the proxy answer one byte at a time. So it takes no tunnel data.
    private static String readProxyHead(InputStream in) throws IOException {
        StringBuilder head = new StringBuilder();
        while (head.length() < MAX_PROXY_HEADER) {
            int next = in.read();
            if (next < 0) {
                break;
            }
            head.append((char) next);
            if (next == '\n' && head.toString().endsWith("\r\n\r\n")) {
                return head.toString();
            }
        }
        throw new IOException("The proxy answer is not complete");
    }

    // Wraps the connection in TLS. The certificate is not validated on purpose.
    private static Socket upgrade(Socket socket, String host, int port, int timeoutMillis)
            throws IOException {
        try {
            TrustManager[] trustAll = {
                new X509TrustManager() {
                    @Override
                    public void checkClientTrusted(X509Certificate[] chain, String authType) {}

                    @Override
                    public void checkServerTrusted(X509Certificate[] chain, String authType) {}

                    @Override
                    public X509Certificate[] getAcceptedIssuers() {
                        return new X509Certificate[0];
                    }
                }
            };
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(null, trustAll, new SecureRandom());
            SSLSocket ssl =
                    (SSLSocket)
                            context.getSocketFactory()
                                    .createSocket(socket, host, port, true);
            ssl.setSoTimeout(timeoutMillis);
            ssl.startHandshake();
            return ssl;
        } catch (GeneralSecurityException e) {
            throw new IOException("TLS setup failed: " + e.getMessage(), e);
        }
    }

    /**
     * Reads one HTTP/1.1 response from the stream. A stream with two pipelined responses gives the
     * first, then the second on the next call.
     */
    public static Response readResponse(InputStream in) throws IOException {
        int blankLines = 0;
        int interim = 0;
        while (true) {
            String statusLine = readLine(in, MAX_LINE);
            if (statusLine == null) {
                return null;
            }
            if (statusLine.isEmpty()) {
                // Tolerate a few blank lines before a status line.
                if (++blankLines > 8) {
                    throw new IOException("Too many blank lines before the status line");
                }
                continue;
            }
            blankLines = 0;
            int status = parseStatus(statusLine);
            int headerBytes = statusLine.length();
            Map<String, String> headers = new LinkedHashMap<>();
            while (true) {
                String line = readLine(in, MAX_LINE);
                if (line == null) {
                    throw new EOFException("The response headers ended early");
                }
                headerBytes += line.length();
                if (headerBytes > 65_536) {
                    throw new IOException("The response headers are too large");
                }
                if (line.isEmpty()) {
                    break;
                }
                int colon = line.indexOf(':');
                if (colon <= 0) {
                    continue;
                }
                String name = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
                String value = line.substring(colon + 1).trim();
                headers.merge(name, value, (a, b) -> a + ", " + b);
            }
            if (status >= 100 && status < 200) {
                // An interim answer has no body.
                if (++interim > 4) {
                    throw new IOException("Too many interim responses");
                }
                continue;
            }
            if (status == 204 || status == 304) {
                return new Response(status, new byte[0], headers);
            }
            String encoding = headers.get("transfer-encoding");
            boolean chunked =
                    encoding != null && encoding.toLowerCase(Locale.ROOT).contains("chunked");
            String lengthHeader = headers.get("content-length");
            if (chunked) {
                return new Response(status, readChunked(in), headers);
            }
            if (lengthHeader != null) {
                long length;
                try {
                    length = Long.parseLong(lengthHeader.trim());
                } catch (NumberFormatException e) {
                    throw new IOException("Bad Content-Length", e);
                }
                if (length < 0 || length > MAX_DRAIN) {
                    throw new IOException("The response body is too large");
                }
                return new Response(status, readFixed(in, length), headers);
            }
            return new Response(status, readToEof(in), headers);
        }
    }

    private static int parseStatus(String statusLine) throws IOException {
        if (!statusLine.startsWith("HTTP/")) {
            throw new IOException("The answer is not HTTP");
        }
        int space = statusLine.indexOf(' ');
        if (space < 0 || statusLine.length() < space + 4) {
            throw new IOException("The status line is not complete");
        }
        String code = statusLine.substring(space + 1, space + 4);
        try {
            return Integer.parseInt(code);
        } catch (NumberFormatException e) {
            throw new IOException("The status code is not a number", e);
        }
    }

    // Reads one line. A null means the stream was closed before the line started.
    private static String readLine(InputStream in, int max) throws IOException {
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
            if (line.size() >= max) {
                throw new IOException("The response line is too long");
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

    private static byte[] readFixed(InputStream in, long length) throws IOException {
        long keep = Math.min(length, MAX_BODY);
        ByteArrayOutputStream body = new ByteArrayOutputStream((int) keep);
        byte[] buffer = new byte[8192];
        long left = length;
        while (left > 0) {
            int want = (int) Math.min(buffer.length, left);
            int got = in.read(buffer, 0, want);
            if (got < 0) {
                throw new EOFException("The response body ended early");
            }
            int store = (int) Math.min(got, keep - body.size());
            if (store > 0) {
                body.write(buffer, 0, store);
            }
            left -= got;
        }
        return body.toByteArray();
    }

    private static byte[] readChunked(InputStream in) throws IOException {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        long total = 0;
        while (true) {
            String sizeLine = readLine(in, MAX_LINE);
            if (sizeLine == null) {
                throw new EOFException("The chunked body ended early");
            }
            int semicolon = sizeLine.indexOf(';');
            String hex = (semicolon >= 0 ? sizeLine.substring(0, semicolon) : sizeLine).trim();
            long size;
            try {
                size = Long.parseLong(hex, 16);
            } catch (NumberFormatException e) {
                throw new IOException("Bad chunk size", e);
            }
            if (size < 0 || size > MAX_DRAIN || total + size > MAX_DRAIN) {
                throw new IOException("The chunked body is too large");
            }
            if (size == 0) {
                // Read the trailer headers up to the empty line.
                while (true) {
                    String trailer = readLine(in, MAX_LINE);
                    if (trailer == null || trailer.isEmpty()) {
                        return body.toByteArray();
                    }
                }
            }
            total += size;
            byte[] chunk = readFixed(in, size);
            int store = Math.min(chunk.length, MAX_BODY - body.size());
            if (store > 0) {
                body.write(chunk, 0, store);
            }
            // The chunk data is followed by CRLF.
            int cr = in.read();
            int lf = in.read();
            if (cr != '\r' || lf != '\n') {
                throw new IOException("The chunk does not end with CRLF");
            }
        }
    }

    private static byte[] readToEof(InputStream in) throws IOException {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        long total = 0;
        while (true) {
            int got = in.read(buffer);
            if (got < 0) {
                return body.toByteArray();
            }
            total += got;
            if (total > MAX_DRAIN) {
                throw new IOException("The response body is too large");
            }
            int store = Math.min(got, MAX_BODY - body.size());
            if (store > 0) {
                body.write(buffer, 0, store);
            }
        }
    }
}
