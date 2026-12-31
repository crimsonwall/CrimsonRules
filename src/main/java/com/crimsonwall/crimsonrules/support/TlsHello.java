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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.IDN;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Builds a small TLS ClientHello and reads the first answer of the server. The class makes no keys
 * and finishes no handshake. All input from the server is untrusted.
 */
public final class TlsHello {

    /** Post-quantum groups. RFC 10024 defines the hybrid groups. The pure groups are an IETF draft. */
    public static final List<Integer> PQ_GROUPS =
            List.of(0x11EC, 0x11EB, 0x11ED, 0x0201, 0x0202, 0x0200);

    /** Classical groups for the control hello: x25519, secp256r1 and secp384r1. */
    static final List<Integer> CLASSICAL_GROUPS = List.of(0x001D, 0x0017, 0x0018);

    private static final int ALERT = 21;
    private static final int HANDSHAKE = 22;
    private static final int SERVER_HELLO = 2;
    private static final int EXT_SERVER_NAME = 0;
    private static final int EXT_SUPPORTED_GROUPS = 10;
    private static final int EXT_EC_POINT_FORMATS = 11;
    private static final int EXT_SIGNATURE_ALGORITHMS = 13;
    private static final int EXT_EXTENDED_MASTER_SECRET = 23;
    private static final int EXT_SUPPORTED_VERSIONS = 43;
    private static final int EXT_KEY_SHARE = 51;
    private static final int EXT_RENEGOTIATION_INFO = 0xFF01;

    /** The largest TLS record that a server can send. */
    private static final int MAX_RECORD = 16384 + 256;

    /** A ServerHello is small. This limit stops a server that sends too much data. */
    private static final int MAX_HANDSHAKE = 32768;

    private static final int MAX_RECORDS = 16;

    /** A ServerHello with this random value is a HelloRetryRequest (RFC 8446 section 4.1.3). */
    private static final byte[] RETRY_RANDOM =
            hex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C");

    private static final SecureRandom RANDOM = new SecureRandom();

    /** The kind of the first answer. NONE means that the answer proves nothing. */
    public enum Kind {
        RETRY_REQUEST,
        SERVER_HELLO,
        ALERT,
        NONE
    }

    /**
     * The first answer of the server.
     *
     * @param kind the kind of the answer
     * @param version the TLS version of a hello, or 0
     * @param code the group of a retry request, or the description of an alert, or 0
     */
    public record Reply(Kind kind, int version, int code) {

        static final Reply NONE = new Reply(Kind.NONE, 0, 0);

        /** True when the server selects one of the offered post-quantum groups. */
        public boolean selectsPostQuantum() {
            return kind == Kind.RETRY_REQUEST && version == 0x0304 && PQ_GROUPS.contains(code);
        }

        /** True when the server clearly does not accept the post-quantum hello. */
        public boolean refusesPostQuantum() {
            // handshake_failure, protocol_version and insufficient_security.
            if (kind == Kind.ALERT) {
                return code == 40 || code == 70 || code == 71;
            }
            // A TLS 1.2 or older server has no post-quantum group.
            return kind == Kind.SERVER_HELLO && version <= 0x0303;
        }

        /** True when the answer is a TLS hello. */
        public boolean isHello() {
            return kind == Kind.SERVER_HELLO || kind == Kind.RETRY_REQUEST;
        }

        /** Gives a short text for the alert evidence. */
        public String text() {
            String tls = switch (version) {
                case 0x0304 -> "TLS 1.3";
                case 0x0303 -> "TLS 1.2";
                case 0x0302 -> "TLS 1.1";
                case 0x0301 -> "TLS 1.0";
                default -> "TLS";
            };
            return switch (kind) {
                case RETRY_REQUEST ->
                        String.format(Locale.ROOT, "%s HelloRetryRequest group 0x%04X", tls, code);
                case SERVER_HELLO -> tls + " ServerHello";
                case ALERT ->
                        "TLS alert "
                                + switch (code) {
                                    case 40 -> "handshake_failure";
                                    case 70 -> "protocol_version";
                                    case 71 -> "insufficient_security";
                                    default -> "unknown";
                                }
                                + " ("
                                + code
                                + ")";
                case NONE -> "no usable answer";
            };
        }
    }

    private TlsHello() {}

    /**
     * Builds the probe hello. It offers TLS 1.3 only, post-quantum groups only and no key share. A
     * server that has one of the groups must answer with a HelloRetryRequest.
     */
    public static byte[] postQuantum(String host) {
        return build(
                host,
                new int[] {0x1301, 0x1302, 0x1303},
                new int[] {0x0304},
                PQ_GROUPS,
                false);
    }

    /** Builds the control hello. It offers usual versions, ciphers and classical groups. */
    public static byte[] control(String host) {
        return build(
                host,
                new int[] {
                    0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC009,
                    0xC013, 0xC00A, 0xC014, 0x009E, 0x009F, 0x009C, 0x009D, 0x002F, 0x0035
                },
                new int[] {0x0304, 0x0303, 0x0302, 0x0301},
                CLASSICAL_GROUPS,
                true);
    }

    // Builds one TLS record that holds the ClientHello.
    private static byte[] build(
            String host, int[] ciphers, int[] versions, List<Integer> groups, boolean legacy) {
        ByteArrayOutputStream extensions = new ByteArrayOutputStream();
        String name = serverName(host);
        if (name != null) {
            byte[] ascii = name.getBytes(StandardCharsets.US_ASCII);
            ByteArrayOutputStream sni = new ByteArrayOutputStream();
            u16(sni, ascii.length + 3);
            sni.write(0);
            u16(sni, ascii.length);
            sni.writeBytes(ascii);
            extension(extensions, EXT_SERVER_NAME, sni.toByteArray());
        }
        ByteArrayOutputStream list = new ByteArrayOutputStream();
        list.write(versions.length * 2);
        for (int version : versions) {
            u16(list, version);
        }
        extension(extensions, EXT_SUPPORTED_VERSIONS, list.toByteArray());
        // ECDSA, EdDSA, RSA and ML-DSA. A missing value must not cause a handshake failure.
        extension(
                extensions,
                EXT_SIGNATURE_ALGORITHMS,
                vector16(
                        0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806, 0x0809,
                        0x080A, 0x080B, 0x0904, 0x0905, 0x0906, 0x0401, 0x0501, 0x0601, 0x0203,
                        0x0201));
        extension(
                extensions,
                EXT_SUPPORTED_GROUPS,
                vector16(groups.stream().mapToInt(Integer::intValue).toArray()));
        // The client share list is empty. So the class needs no key exchange code.
        extension(extensions, EXT_KEY_SHARE, new byte[] {0, 0});
        if (legacy) {
            extension(extensions, EXT_EC_POINT_FORMATS, new byte[] {1, 0});
            extension(extensions, EXT_EXTENDED_MASTER_SECRET, new byte[0]);
            extension(extensions, EXT_RENEGOTIATION_INFO, new byte[] {0});
        }

        ByteArrayOutputStream body = new ByteArrayOutputStream();
        u16(body, 0x0303);
        body.writeBytes(random(32));
        // A session ID keeps old network devices calm (RFC 8446 appendix D.4).
        body.write(32);
        body.writeBytes(random(32));
        body.writeBytes(vector16(ciphers));
        body.write(1);
        body.write(0);
        u16(body, extensions.size());
        body.writeBytes(extensions.toByteArray());

        ByteArrayOutputStream record = new ByteArrayOutputStream();
        record.write(HANDSHAKE);
        u16(record, 0x0301);
        u16(record, body.size() + 4);
        record.write(1);
        record.write(0);
        u16(record, body.size());
        record.writeBytes(body.toByteArray());
        return record.toByteArray();
    }

    // Gives the name for SNI, or null. RFC 6066 does not permit an IP address.
    static String serverName(String host) {
        if (host == null
                || host.isEmpty()
                || host.indexOf(':') >= 0
                || host.matches("[0-9.]+")) {
            return null;
        }
        try {
            String ascii = IDN.toASCII(host, IDN.ALLOW_UNASSIGNED);
            String trimmed = ascii.endsWith(".") ? ascii.substring(0, ascii.length() - 1) : ascii;
            return trimmed.isEmpty() || trimmed.length() > 253 ? null : trimmed;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /**
     * Reads the first answer of the server. A short, large or wrong answer gives NONE.
     *
     * @throws IOException when the network fails or the time limit ends
     */
    public static Reply read(InputStream in) throws IOException {
        ByteArrayOutputStream handshake = new ByteArrayOutputStream();
        for (int count = 0; count < MAX_RECORDS; count++) {
            byte[] header = in.readNBytes(5);
            if (header.length < 5) {
                return Reply.NONE;
            }
            int type = header[0] & 0xFF;
            int length = u16(header, 3);
            if ((header[1] & 0xFF) != 3 || length == 0 || length > MAX_RECORD) {
                return Reply.NONE;
            }
            byte[] data = in.readNBytes(length);
            if (data.length < length) {
                return Reply.NONE;
            }
            if (type == ALERT) {
                if (length != 2 || handshake.size() > 0) {
                    return Reply.NONE;
                }
                int level = data[0] & 0xFF;
                int description = data[1] & 0xFF;
                if (level == 2) {
                    return new Reply(Kind.ALERT, 0, description);
                }
                // A server can warn about an unknown SNI name and then continue.
                if (level == 1 && description == 112) {
                    continue;
                }
                return Reply.NONE;
            }
            if (type != HANDSHAKE) {
                return Reply.NONE;
            }
            handshake.writeBytes(data);
            byte[] bytes = handshake.toByteArray();
            if (bytes.length < 4) {
                continue;
            }
            int size = ((bytes[1] & 0xFF) << 16) | u16(bytes, 2);
            if ((bytes[0] & 0xFF) != SERVER_HELLO || size > MAX_HANDSHAKE) {
                return Reply.NONE;
            }
            if (bytes.length >= size + 4) {
                return serverHello(bytes, 4, size + 4);
            }
        }
        return Reply.NONE;
    }

    // Reads the ServerHello body between two positions. All lengths must agree.
    private static Reply serverHello(byte[] bytes, int start, int end) {
        // Version, random and the length of the session ID.
        int position = start + 35;
        if (position > end) {
            return Reply.NONE;
        }
        int version = u16(bytes, start);
        int sessionId = bytes[start + 34] & 0xFF;
        // Session ID, cipher suite and compression method.
        position += sessionId + 3;
        if (sessionId > 32 || position > end || version < 0x0301 || version > 0x0303) {
            return Reply.NONE;
        }
        boolean retry = true;
        for (int i = 0; i < RETRY_RANDOM.length; i++) {
            retry &= bytes[start + 2 + i] == RETRY_RANDOM[i];
        }
        int group = 0;
        if (position < end) {
            if (position + 2 > end || position + 2 + u16(bytes, position) != end) {
                return Reply.NONE;
            }
            position += 2;
            Set<Integer> seen = new HashSet<>();
            while (position < end) {
                if (position + 4 > end) {
                    return Reply.NONE;
                }
                int type = u16(bytes, position);
                int length = u16(bytes, position + 2);
                position += 4;
                if (position + length > end || !seen.add(type)) {
                    return Reply.NONE;
                }
                if (type == EXT_SUPPORTED_VERSIONS) {
                    // This extension can only select TLS 1.3.
                    if (length != 2 || u16(bytes, position) != 0x0304) {
                        return Reply.NONE;
                    }
                    version = 0x0304;
                } else if (type == EXT_KEY_SHARE && retry) {
                    if (length != 2) {
                        return Reply.NONE;
                    }
                    group = u16(bytes, position);
                }
                position += length;
            }
        }
        if (retry) {
            return version == 0x0304 ? new Reply(Kind.RETRY_REQUEST, version, group) : Reply.NONE;
        }
        return new Reply(Kind.SERVER_HELLO, version, 0);
    }

    // Writes one extension with its type and length.
    private static void extension(ByteArrayOutputStream out, int type, byte[] data) {
        u16(out, type);
        u16(out, data.length);
        out.writeBytes(data);
    }

    // Gives a list of 16-bit values with a 16-bit length.
    private static byte[] vector16(int... values) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        u16(out, values.length * 2);
        for (int value : values) {
            u16(out, value);
        }
        return out.toByteArray();
    }

    private static void u16(ByteArrayOutputStream out, int value) {
        out.write((value >>> 8) & 0xFF);
        out.write(value & 0xFF);
    }

    private static int u16(byte[] bytes, int position) {
        return ((bytes[position] & 0xFF) << 8) | (bytes[position + 1] & 0xFF);
    }

    private static byte[] random(int length) {
        byte[] bytes = new byte[length];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    private static byte[] hex(String text) {
        return java.util.HexFormat.of().parseHex(text);
    }
}
