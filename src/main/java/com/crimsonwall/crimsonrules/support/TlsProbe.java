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

import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Locale;
import org.parosproxy.paros.network.ConnectionParam;

/**
 * Sends one ClientHello on a new connection. The connection follows the ZAP proxy settings. The
 * class never goes around a proxy that ZAP uses for the host.
 */
public final class TlsProbe {

    /** The longest time for one probe step, in milliseconds. */
    private static final int MAX_TIMEOUT_MILLIS = 10_000;

    private static final int MAX_PROXY_HEADER = 8192;

    /**
     * The way to the target. A null proxy host means a direct connection.
     *
     * @param timeoutMillis time limit for the connect, and then for all reads
     */
    public record Route(
            String proxyHost,
            int proxyPort,
            String proxyUser,
            String proxyPassword,
            String userAgent,
            int timeoutMillis) {

        /** Gives a direct route. */
        public static Route direct(int timeoutMillis) {
            return new Route(null, 0, null, null, null, timeoutMillis);
        }

        // The record text must never show the proxy password.
        @Override
        public String toString() {
            return proxyHost == null ? "direct" : "proxy " + proxyHost + ":" + proxyPort;
        }
    }

    private TlsProbe() {}

    /**
     * Reads the ZAP connection settings for one host.
     *
     * @return the route, or null when the class cannot use the ZAP settings. A SOCKS proxy is such a
     *     case.
     */
    // ZAP marks the core connection class as old. The network add-on keeps it correct.
    @SuppressWarnings("deprecation")
    public static Route route(ConnectionParam param, String host) {
        if (param == null || param.isUseSocksProxy()) {
            return null;
        }
        int seconds = param.getTimeoutInSecs();
        int timeout =
                seconds > 0
                        ? (int) Math.min(seconds * 1000L, MAX_TIMEOUT_MILLIS)
                        : MAX_TIMEOUT_MILLIS;
        if (!param.isUseProxy(host)) {
            return Route.direct(timeout);
        }
        String proxy = param.getProxyChainName();
        if (proxy == null || proxy.isBlank()) {
            return null;
        }
        boolean auth = param.isUseProxyChainAuth();
        return new Route(
                proxy,
                param.getProxyChainPort(),
                auth ? param.getProxyChainUserName() : null,
                auth ? param.getProxyChainPassword() : null,
                param.getDefaultUserAgent(),
                timeout);
    }

    /**
     * Sends the hello and reads the first answer.
     *
     * @throws IOException when the connection, the proxy tunnel or a read fails
     */
    public static TlsHello.Reply exchange(Route route, String host, int port, byte[] hello)
            throws IOException {
        try (Socket socket = open(route, host, port)) {
            OutputStream out = socket.getOutputStream();
            out.write(hello);
            out.flush();
            return TlsHello.read(deadline(socket, route.timeoutMillis()));
        }
    }

    // Opens a connection to the target, direct or through an HTTP CONNECT tunnel.
    private static Socket open(Route route, String host, int port) throws IOException {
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
                    request.append("User-Agent: " + route.userAgent().replaceAll("[\\r\\n]", "") + "\r\n");
                }
                if (credential != null) {
                    request.append("Proxy-Authorization: Basic " + credential + "\r\n");
                }
                OutputStream out = socket.getOutputStream();
                out.write(request.append("\r\n").toString().getBytes(StandardCharsets.UTF_8));
                out.flush();
                String head = readHead(deadline(socket, route.timeoutMillis()));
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
                            Base64.getEncoder()
                                    .encodeToString(pair.getBytes(StandardCharsets.UTF_8));
                    continue;
                }
                throw new IOException("The proxy did not open a tunnel");
            } finally {
                if (!open) {
                    socket.close();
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
                socket.close();
            }
        }
    }

    // Reads the proxy answer one byte at a time. So it takes no TLS data.
    private static String readHead(InputStream in) throws IOException {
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

    // Limits the total read time. A socket time limit alone permits a very slow answer.
    private static InputStream deadline(Socket socket, int timeoutMillis) throws IOException {
        long end = System.nanoTime() + timeoutMillis * 1_000_000L;
        return new FilterInputStream(socket.getInputStream()) {
            private void arm() throws IOException {
                long left = (end - System.nanoTime()) / 1_000_000L;
                if (left <= 0) {
                    throw new SocketTimeoutException("The read time limit ended");
                }
                socket.setSoTimeout((int) left);
            }

            @Override
            public int read() throws IOException {
                arm();
                return super.read();
            }

            @Override
            public int read(byte[] buffer, int offset, int length) throws IOException {
                arm();
                return super.read(buffer, offset, length);
            }
        };
    }
}
