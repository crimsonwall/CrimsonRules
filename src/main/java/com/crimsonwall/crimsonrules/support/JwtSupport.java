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

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.json.JSONObject;

/** JWT parsing and unsigned ("alg: none") mutation helpers. */
public final class JwtSupport {

    private static final Pattern JWT =
            // The left boundary and the limits keep the search time linear on hostile text.
            // A URL escape such as %20 or %3A is also a boundary.
            Pattern.compile(
                    "(?:(?<![A-Za-z0-9_-])|(?<=%[0-9A-Fa-f]{2}))"
                            + "eyJ[A-Za-z0-9_-]{4,16384}+\\.[A-Za-z0-9_-]{0,16384}+"
                            + "\\.[A-Za-z0-9_-]{0,8192}+");

    private JwtSupport() {}

    public static List<String> findTokens(String text) {
        Set<String> out = new LinkedHashSet<>();
        if (text == null) {
            return new ArrayList<>();
        }
        Matcher m = JWT.matcher(text);
        while (m.find()) {
            out.add(m.group());
        }
        return new ArrayList<>(out);
    }

    public static JSONObject header(String token) {
        try {
            String[] parts = token.split("\\.", -1);
            if (parts.length < 2) {
                return null;
            }
            byte[] raw = Base64.getUrlDecoder().decode(pad(parts[0]));
            JSONObject obj = new JSONObject(new String(raw, StandardCharsets.UTF_8));
            if (!obj.has("alg")) {
                return null;
            }
            return obj;
        } catch (Exception e) {
            return null;
        }
    }

    public static boolean isAlgNone(String token) {
        JSONObject h = header(token);
        if (h == null) {
            return false;
        }
        return h.optString("alg", "").equalsIgnoreCase("none");
    }

    public static boolean isEmptySignature(String token) {
        String[] parts = token.split("\\.", -1);
        return parts.length == 3 && parts[2].isEmpty();
    }

    public static String withAlg(String token, String alg, boolean keepSignature) {
        try {
            String[] parts = token.split("\\.", -1);
            if (parts.length < 2) {
                return null;
            }
            JSONObject h = header(token);
            if (h == null) {
                return null;
            }
            h.put("alg", alg);
            String newHeader =
                    Base64.getUrlEncoder()
                            .withoutPadding()
                            .encodeToString(h.toString().getBytes(StandardCharsets.UTF_8));
            String sig = keepSignature && parts.length > 2 ? parts[2] : "";
            return newHeader + "." + parts[1] + "." + sig;
        } catch (Exception e) {
            return null;
        }
    }

    public static String redact(String token) {
        if (token == null || token.length() < 16) {
            return "[redacted-jwt]";
        }
        return token.substring(0, 8) + "..." + token.substring(token.length() - 4);
    }


    /**
     * Returns a copy of the token with one signature character flipped, or null when the token has
     * an empty/absent signature segment.
     */
    public static String tamperSignature(String token) {
        if (token == null) {
            return null;
        }
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3 || parts[2].isEmpty()) {
            return null;
        }
        String sig = parts[2];
        // The last character can hold only padding bits. A middle character always counts.
        int middle = sig.length() / 2;
        char replacement = sig.charAt(middle) == 'A' ? 'B' : 'A';
        return parts[0]
                + "."
                + parts[1]
                + "."
                + sig.substring(0, middle)
                + replacement
                + sig.substring(middle + 1);
    }

    /** Whether a response body looks like an authentication/authorization failure. */
    public static boolean looksLikeAuthError(String body) {
        if (body == null) {
            return false;
        }
        String lower = body.toLowerCase(Locale.ROOT);
        return lower.contains("unauthorized")
                || lower.contains("forbidden")
                || lower.contains("invalid token")
                || lower.contains("signature")
                || lower.contains("login")
                || lower.contains("authentication required")
                || lower.contains("access denied");
    }

    /** Conservative response comparison used by active JWT acceptance checks. */
    public static boolean similarBody(String a, String b) {
        String left = a == null ? "" : a;
        String right = b == null ? "" : b;
        if (left.equals(right)) {
            return true;
        }
        if (left.isEmpty() || right.isEmpty()) {
            return false;
        }
        int max = Math.max(left.length(), right.length());
        return Math.abs(left.length() - right.length()) / (double) max <= 0.20;
    }

    public static String algOf(String token) {
        JSONObject h = header(token);
        return h == null ? "" : h.optString("alg", "").toLowerCase(Locale.ROOT);
    }

    private static String pad(String s) {
        int mod = s.length() % 4;
        if (mod == 2) return s + "==";
        if (mod == 3) return s + "=";
        return s;
    }
}
