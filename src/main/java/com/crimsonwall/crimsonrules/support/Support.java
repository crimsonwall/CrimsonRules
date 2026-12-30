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

import java.security.SecureRandom;
import java.util.Locale;
import org.parosproxy.paros.core.scanner.Plugin;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMessage;

/** Small shared helpers for scan rules. */
public final class Support {

    /** Maximum response-body characters handed to rules for matching. */
    public static final int MAX_BODY_CHARS = 1_000_000;

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final char[] ALPHANUMERIC =
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".toCharArray();

    private Support() {}

    /**
     * Attack strength as 0 (Low) to 3 (Insane). The enum ordinal starts with a "Default" value, so
     * it is one higher than this.
     */
    public static int level(Plugin.AttackStrength strength) {
        if (strength == Plugin.AttackStrength.LOW) {
            return 0;
        }
        if (strength == Plugin.AttackStrength.HIGH) {
            return 2;
        }
        return strength == Plugin.AttackStrength.INSANE ? 3 : 1;
    }

    /**
     * A random path next to the given path. It keeps the file extension and a trailing slash, so
     * the server handles it in the same way.
     */
    public static String siblingPath(String path) {
        String value = path == null || path.isEmpty() ? "/" : path;
        boolean slash = value.length() > 1 && value.endsWith("/");
        if (slash) {
            value = value.substring(0, value.length() - 1);
        }
        int cut = value.lastIndexOf('/');
        String name = value.substring(cut + 1);
        int dot = name.lastIndexOf('.');
        String extension = dot > 0 ? name.substring(dot) : "";
        return value.substring(0, cut + 1)
                + "crimson-"
                + randomString(10)
                + extension
                + (slash ? "/" : "");
    }

    public static String randomString(int length) {
        StringBuilder out = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            out.append(ALPHANUMERIC[RANDOM.nextInt(ALPHANUMERIC.length)]);
        }
        return out.toString();
    }

    public static int randomInt(int minInclusive, int maxInclusive) {
        return minInclusive + RANDOM.nextInt(maxInclusive - minInclusive + 1);
    }

    public static String body(HttpMessage msg) {
        if (msg == null || msg.getResponseBody() == null) {
            return "";
        }
        String value = msg.getResponseBody().toString();
        return value.length() <= MAX_BODY_CHARS ? value : value.substring(0, MAX_BODY_CHARS);
    }

    public static String headersAndStatus(HttpMessage msg) {
        if (msg == null || msg.getResponseHeader() == null) {
            return "";
        }
        return msg.getResponseHeader().toString();
    }

    public static String fullResponse(HttpMessage msg) {
        return headersAndStatus(msg) + body(msg);
    }

    public static int status(HttpMessage msg) {
        if (msg == null || msg.getResponseHeader() == null) {
            return 0;
        }
        return msg.getResponseHeader().getStatusCode();
    }

    public static String contentType(HttpMessage msg) {
        if (msg == null || msg.getResponseHeader() == null) {
            return "";
        }
        String value = msg.getResponseHeader().getHeader(HttpHeader.CONTENT_TYPE);
        return value == null ? "" : value.toLowerCase(Locale.ROOT);
    }

    public static String requestContentType(HttpMessage msg) {
        if (msg == null || msg.getRequestHeader() == null) {
            return "";
        }
        String value = msg.getRequestHeader().getHeader(HttpHeader.CONTENT_TYPE);
        return value == null ? "" : value.toLowerCase(Locale.ROOT);
    }

    public static String truncate(String value, int max) {
        if (value == null) {
            return "";
        }
        return value.length() <= max ? value : value.substring(0, max);
    }

    public static String snippetAround(String text, String needle, int radius) {
        if (text == null || needle == null || needle.isEmpty()) {
            return "";
        }
        int index = text.indexOf(needle);
        if (index < 0) {
            return truncate(text, radius * 2);
        }
        int start = Math.max(0, index - radius);
        int end = Math.min(text.length(), index + needle.length() + radius);
        return text.substring(start, end);
    }

    /** Strips volatile whitespace so simple response comparisons are less noisy. */
    public static String compact(String value) {
        if (value == null) {
            return "";
        }
        return value.replaceAll("\\s+", " ").trim();
    }
}
